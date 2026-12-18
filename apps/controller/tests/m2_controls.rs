//! M2: approvals, permissions, session security and TLS through the controller.
mod common;

use common::*;
use serde_json::json;

async fn setup_route(env: &Env, admin: &Api, host: &str) -> (String, String) {
    admin.allow_loopback_upstreams().await;
    let a = backend("alpha").await;
    let pool = admin.post("/api/v1/pools", json!({"name": format!("pool-{host}"), "targets": [a.addr.to_string()]})).await.ok(201).id();
    let route = admin.post("/api/v1/routes", json!({"host": host, "prefix": "/", "pool_id": pool})).await.ok(201).id();
    let _ = env;
    (pool, route)
}

/// Section 2 / AP-01: production activation and production publishes need an
/// independent second approver bound to the exact digest; drift and expiry invalidate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ap01_two_person_approval_digest_drift_and_expiry() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let gw = admin.allow_loopback_upstreams().await;

    // Activation needs two eligible accounts.
    let r = admin.post("/api/v1/changes", json!({"kind": "activate", "gateway_id": gw})).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.body["code"], "insufficient_accounts");
    let bob = admin.create_user(&env, "bob", "administrator").await;

    let act = admin.post("/api/v1/changes", json!({"kind": "activate", "gateway_id": gw})).await.ok(201);
    assert_eq!(act.body["status"], "pending_approval");
    assert!(act.body["requires_approval"].as_bool().unwrap());
    let digest = act.body["digest"].as_str().unwrap().to_string();
    // Self-approval is refused.
    let own = admin.post(&format!("/api/v1/changes/{}/approve", act.id()), json!({"digest": digest})).await;
    assert_eq!(own.status, 403, "{}", own.body);
    assert_eq!(own.body["code"], "self_approval");
    // Digest must match exactly what was reviewed.
    let wrong = bob.post(&format!("/api/v1/changes/{}/approve", act.id()), json!({"digest": "0".repeat(64)})).await;
    assert_eq!(wrong.status, 409);
    // Execute before approval fails.
    let key = uuid::Uuid::new_v4().to_string();
    let early = admin
        .send(reqwest::Method::POST, &format!("/api/v1/changes/{}/execute", act.id()), None, &[("idempotency-key", &key)])
        .await;
    assert_eq!(early.status, 409, "{}", early.body);
    bob.post(&format!("/api/v1/changes/{}/approve", act.id()), json!({"digest": digest})).await.ok(200);
    let job = admin.execute(&act.id()).await;
    assert_eq!(job["status"], "succeeded", "{job}");
    assert_eq!(admin.get("/api/v1/gateways").await.body[0]["environment"], "production");

    // Production publish now requires approval. Build two candidates on the same base.
    let a = backend("alpha").await;
    let pool = admin.post("/api/v1/pools", json!({"name": "p", "targets": [a.addr.to_string()]})).await.ok(201).id();
    admin.post("/api/v1/routes", json!({"host": "prod.example.test", "prefix": "/", "pool_id": pool})).await.ok(201);
    let rev_a = admin.post("/api/v1/revisions", json!({"expected_active_revision": 0})).await.ok(201).body;
    let rev_b = admin.post("/api/v1/revisions", json!({"expected_active_revision": 0})).await.ok(201).body;
    let ch_a = admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev_a["id"]})).await.ok(201);
    let ch_b = admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev_b["id"]})).await.ok(201);
    assert_eq!(ch_a.body["status"], "pending_approval");
    for ch in [&ch_a, &ch_b] {
        bob.post(&format!("/api/v1/changes/{}/approve", ch.id()), json!({"digest": ch.body["digest"]})).await.ok(200);
    }
    // B goes first; A's approval is now for a stale base → drift.
    assert_eq!(admin.execute(&ch_b.id()).await["status"], "succeeded");
    let key = uuid::Uuid::new_v4().to_string();
    let drift = admin
        .send(reqwest::Method::POST, &format!("/api/v1/changes/{}/execute", ch_a.id()), None, &[("idempotency-key", &key)])
        .await;
    assert_eq!(drift.status, 409, "{}", drift.body);
    assert_eq!(drift.body["code"], "drift");
    assert_eq!(env.proxy.get("prod.example.test", "/").await.1["backend"], "alpha");

    // Approval expiry: a 15-minute-old approval no longer authorizes execution.
    let rev_c = admin.post("/api/v1/revisions", json!({"expected_active_revision": 2})).await.ok(201).body;
    let ch_c = admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev_c["id"]})).await.ok(201);
    bob.post(&format!("/api/v1/changes/{}/approve", ch_c.id()), json!({"digest": ch_c.body["digest"]})).await.ok(200);
    sqlx::query("UPDATE approvals SET expires_at = now() - interval '1 second' WHERE change_id = $1::uuid")
        .bind(ch_c.id())
        .execute(&env.state.db)
        .await
        .unwrap();
    let key = uuid::Uuid::new_v4().to_string();
    let expired = admin
        .send(reqwest::Method::POST, &format!("/api/v1/changes/{}/execute", ch_c.id()), None, &[("idempotency-key", &key)])
        .await;
    assert_eq!(expired.status, 409, "{}", expired.body);
    assert_eq!(expired.body["code"], "approval_expired");
}

/// AC-01/AC-02: role and scope enforcement on the server; denials are audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac01_roles_enforced_server_side_and_denials_audited() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let (pool, _) = setup_route(&env, &admin, "rbac.example.test").await;
    let dev = admin.create_user(&env, "dev", "developer").await;
    let viewer = admin.create_user(&env, "viewer", "viewer").await;
    let analyst = admin.create_user(&env, "analyst", "analyst").await;

    // Developer: may draft and simulate, may not propose publish or manage users.
    dev.post("/api/v1/routes", json!({"host": "dev.example.test", "prefix": "/", "pool_id": pool})).await.ok(201);
    let rev = dev.post("/api/v1/revisions", json!({"expected_active_revision": 0})).await.ok(201).body;
    let denied = dev.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev["id"]})).await;
    assert_eq!(denied.status, 403, "{}", denied.body);
    assert_eq!(dev.post("/api/v1/users", json!({"username": "x", "display_name": "x", "password": ADMIN_PASSWORD})).await.status, 403);
    // Viewer: no routes, no events.
    assert_eq!(viewer.get("/api/v1/routes").await.status, 403);
    assert_eq!(viewer.get("/api/v1/events").await.status, 403);
    assert_eq!(viewer.get("/api/v1/audit").await.status, 403);
    // Analyst: events and audit, but no route drafts.
    analyst.get("/api/v1/events").await.ok(200);
    analyst.get("/api/v1/audit").await.ok(200);
    assert_eq!(analyst.post("/api/v1/routes", json!({"host": "a.example.test", "prefix": "/", "pool_id": pool})).await.status, 403);

    let audit = admin.get("/api/v1/audit?result=denied&limit=200").await.ok(200).body;
    let denied_actions: Vec<&str> = audit["items"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    assert!(denied_actions.iter().any(|a| a.starts_with("changes.propose")), "{denied_actions:?}");
    assert!(denied_actions.contains(&"events.search"), "{denied_actions:?}");

    // Revoking a grant takes effect on the next request.
    let users = admin.get("/api/v1/users").await.ok(200).body;
    let analyst_user = users.as_array().unwrap().iter().find(|u| u["username"] == "analyst").unwrap().clone();
    let grant_id = analyst_user["grants"][0]["id"].as_str().unwrap();
    let r = admin
        .send(reqwest::Method::DELETE, &format!("/api/v1/users/{}/grants/{grant_id}", analyst_user["id"].as_str().unwrap()), None, &[])
        .await;
    assert!(r.status == 200 || r.status == 204, "{}", r.body);
    assert_eq!(analyst.get("/api/v1/events").await.status, 403);
}

/// AC-03: login throttling, CSRF, logout, one-time bootstrap; AUTH-01 detection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac03_sessions_throttling_csrf_and_auth01() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    // Bootstrap is one-time.
    let again = Api::anonymous(&env)
        .post("/api/v1/bootstrap", json!({"username": "eve", "display_name": "Eve", "password": ADMIN_PASSWORD}))
        .await;
    assert!(again.status == 409 || again.status == 403, "{}", again.body);
    // Writes need the CSRF header.
    let mut no_csrf = admin.clone();
    no_csrf.csrf = None;
    let r = no_csrf.post("/api/v1/pools", json!({"name": "x", "targets": ["127.0.0.1:1"]})).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.body["code"], "csrf_failed");
    // Unauthenticated reads are refused.
    assert_eq!(Api::anonymous(&env).get("/api/v1/routes").await.status, 401);

    // Five failures lock the account temporarily, even for the right password.
    for _ in 0..5 {
        assert_eq!(Api::login(&env, "admin", "wrong password!!").await.err().unwrap().status, 401);
    }
    let locked = Api::login(&env, "admin", ADMIN_PASSWORD).await.err().expect("must be throttled");
    assert_eq!(locked.status, 429, "{}", locked.body);
    // Failures for unknown users from the same source raise AUTH-01 (10 in 5 minutes).
    for i in 0..6 {
        let _ = Api::login(&env, &format!("ghost{i}"), "nope nope nope").await;
    }
    let alert = eventually(15, || async {
        let alerts = admin.get("/api/v1/alerts?rule_id=AUTH-01").await.body;
        alerts.as_array().and_then(|a| a.first().cloned())
    })
    .await;
    assert_eq!(alert["severity"], "high");
    assert!(alert["count"].as_i64().unwrap() >= 10, "{alert}");

    // Logout revokes the session server-side.
    let r = admin.send(reqwest::Method::DELETE, "/api/v1/session", None, &[]).await;
    assert_eq!(r.status, 204);
    assert_eq!(admin.get("/api/v1/routes").await.status, 401);
}

/// PX-03: certificate upload validates key match, hosts and dates; rotation is a new
/// version published through a revision; the proxy serves it over SNI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn px03_certificate_upload_publish_and_rotation() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let (pool, _) = setup_route(&env, &admin, "plain.example.test").await;
    let (cert1, key1) = self_signed(&["secure.example.test"]);
    let (_, other_key) = self_signed(&["secure.example.test"]);
    // Key mismatch and host coverage are rejected.
    let bad = admin.upload_certificate("secure", &cert1, &other_key, "secure.example.test", None).await;
    assert_eq!(bad.status, 422, "{}", bad.body);
    let bad = admin.upload_certificate("secure", &cert1, &key1, "other.example.test", None).await;
    assert_eq!(bad.status, 422, "{}", bad.body);
    let up = admin.upload_certificate("secure", &cert1, &key1, "secure.example.test", None).await.ok(201);
    assert!(up.body.get("private_key").is_none() && !up.body.to_string().contains("PRIVATE KEY"), "key material must never be returned");
    let cert_id = up.id();
    admin
        .post("/api/v1/routes", json!({"host": "secure.example.test", "prefix": "/", "pool_id": pool, "certificate_id": cert_id, "force_https": true}))
        .await
        .ok(201);
    let (_, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "{job}");

    // HTTP redirects; HTTPS serves with the uploaded certificate.
    let r = http().get(format!("http://{}/", env.proxy.http)).header("host", "secure.example.test").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 308);
    let fetch = |pem: String| {
        let https = env.proxy.https;
        async move {
            let c = reqwest::Client::builder()
                .no_proxy()
                .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
                .resolve("secure.example.test", https)
                .build()
                .unwrap();
            c.get(format!("https://secure.example.test:{}/", https.port())).send().await
        }
    };
    let ok = fetch(cert1.clone()).await.unwrap();
    assert_eq!(ok.status().as_u16(), 200);

    // Rotation: new version, then publish; clients trusting only the new cert succeed.
    let (cert2, key2) = self_signed(&["secure.example.test"]);
    admin.upload_certificate("secure", &cert2, &key2, "", Some(&cert_id)).await.ok(201);
    assert!(fetch(cert2.clone()).await.is_err(), "new version must not be live before publish");
    let (_, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "{job}");
    assert_eq!(fetch(cert2).await.unwrap().status().as_u16(), 200);
    assert!(fetch(cert1).await.is_err());
}
