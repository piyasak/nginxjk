//! M1 vertical slice through the real stack: API → PostgreSQL → proxy process → backend.
mod common;

use common::*;
use serde_json::json;

/// PX-01/PX-06/UI-02: a route created through the API serves real HTTP through the
/// proxy; an invalid candidate cannot be published and leaves the active route serving;
/// rollback restores old content as a new revision number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_route_publish_reject_and_rollback_through_real_proxy() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    admin.allow_loopback_upstreams().await;
    let a = backend("alpha").await;
    let b = backend("beta").await;

    let pool_a = admin.post("/api/v1/pools", json!({"name": "pool-a", "targets": [a.addr.to_string()]})).await.ok(201).id();
    let pool_b = admin.post("/api/v1/pools", json!({"name": "pool-b", "targets": [b.addr.to_string()]})).await.ok(201).id();
    let route = admin.post("/api/v1/routes", json!({"host": "app.example.test", "prefix": "/", "pool_id": pool_a})).await.ok(201);

    // Before publishing, the proxy has no snapshot: not ready.
    let (status, _) = env.proxy.get("app.example.test", "/").await;
    assert_eq!(status, 503, "proxy must not serve before a snapshot is published");

    // Simulation is a prediction and does no I/O.
    let sim = admin
        .post(
            &format!("/api/v1/routes/{}/simulate", route.id()),
            json!({"host": "app.example.test", "path": "/x", "source_ip": "203.0.113.9"}),
        )
        .await
        .ok(200);
    assert_eq!(sim.body["result"]["verification"], "predicted", "{}", sim.body);
    assert_eq!(sim.body["result"]["route_id"], route.body["id"]);

    let (rev1, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "job: {job}");
    assert_eq!(rev1["number"], 1);
    let (status, body) = env.proxy.get("app.example.test", "/hello").await;
    assert_eq!(status, 200);
    assert_eq!(body["backend"], "alpha");

    // Unknown host → 404 from the proxy, not forwarded.
    assert_eq!(env.proxy.get("other.example.test", "/").await.0, 404);

    // Gateway reports in-sync with the acknowledged digest once the poller observes it.
    eventually(10, || async {
        let g = admin.get("/api/v1/gateways").await.body[0].clone();
        (g["sync_state"] == "in_sync" && g["observed_revision"] == 1).then_some(())
    })
    .await;

    // Invalid candidate: route to an archived pool is impossible, so use a blocked
    // destination (metadata service). The revision is stored as invalid and cannot be published.
    admin.post("/api/v1/pools", json!({"name": "bad", "targets": ["169.254.169.254:80"]})).await.ok(201);
    let bad_pool = admin.get("/api/v1/pools").await.body.as_array().unwrap().iter().find(|p| p["name"] == "bad").unwrap()["id"].clone();
    admin.post("/api/v1/routes", json!({"host": "evil.example.test", "prefix": "/", "pool_id": bad_pool})).await.ok(201);
    let rev2 = admin.post("/api/v1/revisions", json!({"expected_active_revision": 1})).await.ok(201).body;
    assert_eq!(rev2["status"], "invalid", "revision: {rev2}");
    let r = admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev2["id"]})).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.body["code"], "revision_not_valid");
    // Active route unaffected.
    assert_eq!(env.proxy.get("app.example.test", "/").await.1["backend"], "alpha");

    // Fix the draft: archive the bad route, move the app route to pool B, publish rev 3.
    let routes = admin.get("/api/v1/routes").await.body;
    let evil = routes.as_array().unwrap().iter().find(|r| r["host"] == "evil.example.test").unwrap().clone();
    let er = admin.get(&format!("/api/v1/routes/{}", evil["id"].as_str().unwrap())).await;
    admin.patch(&format!("/api/v1/routes/{}", evil["id"].as_str().unwrap()), json!({"archived": true}), &er.etag()).await.ok(200);
    let rr = admin.get(&format!("/api/v1/routes/{}", route.id())).await;
    admin.patch(&format!("/api/v1/routes/{}", route.id()), json!({"pool_id": pool_b}), &rr.etag()).await.ok(200);

    // Stale If-Match is refused (optimistic concurrency).
    let stale = admin.patch(&format!("/api/v1/routes/{}", route.id()), json!({"pool_id": pool_a}), &rr.etag()).await;
    assert_eq!(stale.status, 412, "{}", stale.body);

    let (rev3, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "job: {job}");
    assert_eq!(rev3["number"], 3);
    assert_eq!(env.proxy.get("app.example.test", "/").await.1["backend"], "beta");

    // Rollback to revision 1 creates revision 4 with revision 1's content.
    let ch = admin.post("/api/v1/changes", json!({"kind": "rollback", "target_revision_id": rev1["id"]})).await.ok(201);
    assert_eq!(ch.body["payload"]["revision_number"], 4);
    let job = admin.execute(&ch.id()).await;
    assert_eq!(job["status"], "succeeded", "job: {job}");
    assert_eq!(env.proxy.get("app.example.test", "/").await.1["backend"], "alpha");
    let revs = admin.get("/api/v1/revisions").await.ok(200).body;
    let r4 = revs.as_array().unwrap().iter().find(|r| r["number"] == 4).unwrap();
    assert_eq!(r4["source"], "rollback");
    assert_eq!(r4["content_digest"], rev1["content_digest"], "rollback must restore identical content");

    // Executing the same change again with a new key is refused (already queued/done).
    let again =
        admin.send(reqwest::Method::POST, &format!("/api/v1/changes/{}/execute", ch.id()), None, &[("idempotency-key", "k-2")]).await;
    assert_eq!(again.status, 409, "{}", again.body);

    // Audit trail records the publishes with digests.
    let audit = admin.get("/api/v1/audit?limit=200").await.ok(200).body;
    let actions: Vec<&str> = audit["items"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    assert!(actions.contains(&"changes.execute"));
    assert!(actions.iter().any(|a| a.starts_with("jobs.") || a.contains("publish")), "actions: {actions:?}");
}

/// PX-06: idempotent execute — replaying the same Idempotency-Key returns the original
/// 202 without creating a second job; reusing it for another request is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn px06_execute_is_idempotent() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    admin.allow_loopback_upstreams().await;
    let a = backend("alpha").await;
    let pool = admin.post("/api/v1/pools", json!({"name": "p", "targets": [a.addr.to_string()]})).await.ok(201).id();
    admin.post("/api/v1/routes", json!({"host": "idem.example.test", "prefix": "/", "pool_id": pool})).await.ok(201);
    let rev = admin.post("/api/v1/revisions", json!({"expected_active_revision": 0})).await.ok(201).body;
    let ch = admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev["id"]})).await.ok(201).id();
    let path = format!("/api/v1/changes/{ch}/execute");
    let first = admin.send(reqwest::Method::POST, &path, None, &[("idempotency-key", "same-key")]).await.ok(202);
    let second = admin.send(reqwest::Method::POST, &path, None, &[("idempotency-key", "same-key")]).await.ok(202);
    assert_eq!(first.body["job_id"], second.body["job_id"]);
    let missing = admin.send(reqwest::Method::POST, &path, None, &[]).await;
    assert_eq!(missing.status, 400, "{}", missing.body);
    let job = admin.wait_job(first.body["job_id"].as_str().unwrap()).await;
    assert_eq!(job["status"], "succeeded");
    // Same key with a different request is refused.
    let other = admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev["id"]})).await;
    assert!(other.status == 409 || other.status == 201);
    let reuse = admin
        .send(
            reqwest::Method::POST,
            "/api/v1/changes",
            Some(json!({"kind": "rollback", "target_revision_id": rev["id"]})),
            &[("idempotency-key", "same-key")],
        )
        .await;
    assert_eq!(reuse.status, 409, "{}", reuse.body);
    assert_eq!(reuse.body["code"], "idempotency_key_reused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops01_liveness_and_readiness_endpoints() {
    let Some(env) = common::start("pilot").await else { return };
    let c = common::http();
    let live = c.get(format!("{}/healthz", env.base)).send().await.unwrap();
    assert_eq!(live.status(), 200);
    let ready = c.get(format!("{}/readyz", env.base)).send().await.unwrap();
    assert_eq!(ready.status(), 200);
    assert_eq!(ready.text().await.unwrap(), "ready");
    // Health endpoints carry the same security headers as the API.
    let live = c.get(format!("{}/healthz", env.base)).send().await.unwrap();
    assert!(live.headers().contains_key("x-content-type-options"));
}
