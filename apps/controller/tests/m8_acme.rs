//! WS-02: automatic HTTPS against Pebble, Let's Encrypt's ACME test server, running
//! locally. Pebble validates HTTP-01 by connecting to the real proxy, so this covers the
//! whole path: terms, account, order, challenge on the proxy, issuance, encrypted key,
//! go-live, HTTPS with the issued certificate, renewal and failure reporting.
//!
//! Needs `scripts/pebble-local.sh` (or RUSTGATE_TEST_PEBBLE_DIR); skipped otherwise unless
//! RUSTGATE_REQUIRE_PEBBLE=1. No real certificate authority is contacted.

mod common;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use serde_json::{json, Value};

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pebble_dir() -> Option<PathBuf> {
    let dir = std::env::var("RUSTGATE_TEST_PEBBLE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/pebble"));
    if dir.join("bin/pebble").exists() {
        return Some(dir);
    }
    assert!(std::env::var("RUSTGATE_REQUIRE_PEBBLE").is_err(), "Pebble not found in {}: run scripts/pebble-local.sh", dir.display());
    eprintln!("skipping: Pebble not built (scripts/pebble-local.sh)");
    None
}

async fn wait_order(api: &Api, id: &str) -> Value {
    eventually(90, || async {
        let o = api.get(&format!("/api/v1/acme/orders/{id}")).await.ok(200).body;
        (o["status"] != "pending").then_some(o)
    })
    .await
}

#[tokio::test]
async fn ws02_automatic_https_issues_serves_and_renews_with_pebble() {
    let Some(pebble) = pebble_dir() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (dns, mgmt, acme, acme_mgmt) = (free_port(), free_port(), free_port(), free_port());
    let directory = format!("https://localhost:{acme}/dir");
    let ca_file = pebble.join("certs/pebble.minica.pem");
    let Some(env) =
        start_with("pilot", &["--acme-directory".into(), directory.clone(), "--acme-ca-file".into(), ca_file.to_str().unwrap().into()])
            .await
    else {
        return;
    };

    // DNS: every name resolves to 127.0.0.1, where the proxy's HTTP listener is.
    let _dns = Kill(
        Command::new(pebble.join("bin/pebble-challtestsrv"))
            .args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", &format!("127.0.0.1:{dns}")])
            .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-management", &format!("127.0.0.1:{mgmt}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    // Certificates valid for 20 days: inside the 30-day renewal window from the start.
    let config = json!({"pebble": {
        "listenAddress": format!("127.0.0.1:{acme}"),
        "managementListenAddress": format!("127.0.0.1:{acme_mgmt}"),
        "certificate": pebble.join("certs/localhost/cert.pem"),
        "privateKey": pebble.join("certs/localhost/key.pem"),
        "httpPort": env.proxy.http.port(),
        "tlsPort": free_port(),
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false,
        "domainBlocklist": ["blocked-domain.example"],
        "retryAfter": {"authz": 1, "order": 1},
        "keyAlgorithm": "ecdsa",
        "profiles": {"default": {"description": "test", "validityPeriod": 1_728_000}}
    }});
    let cfg_path = tmp.path().join("pebble.json");
    std::fs::write(&cfg_path, config.to_string()).unwrap();
    let _ca = Kill(
        Command::new(pebble.join("bin/pebble"))
            .args(["-config", cfg_path.to_str().unwrap(), "-dnsserver", &format!("127.0.0.1:{dns}")])
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let ca_pem = std::fs::read(&ca_file).unwrap();
    let pebble_http = reqwest::Client::builder()
        .no_proxy()
        .user_agent("rustgate-test")
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for _ in 0..200 {
        match pebble_http.get(&directory).send().await {
            Ok(r) if r.status().is_success() => break,
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let admin = Api::bootstrap(&env).await;
    let op = admin.create_user(&env, "op1", "operator").await;
    let dev = admin.create_user(&env, "dev1", "developer").await;

    // Configured but not ready until an administrator accepts the CA's terms.
    let st = dev.get("/api/v1/acme").await.ok(200).body;
    assert_eq!((st["enabled"].as_bool(), st["ready"].as_bool()), (Some(true), Some(false)), "{st}");
    assert_eq!(st["directory_url"], directory);
    let early = op.post("/api/v1/acme/orders", json!({"hosts": ["shop.example.com"]})).await;
    assert_eq!((early.status, early.body["code"].as_str()), (409, Some("acme_terms_required")), "{}", early.body);
    assert_eq!(op.send(reqwest::Method::PUT, "/api/v1/acme", Some(json!({"agree_terms": true})), &[]).await.status, 403);
    let refused = admin.send(reqwest::Method::PUT, "/api/v1/acme", Some(json!({"agree_terms": false})), &[]).await;
    assert_eq!(refused.status, 422);
    let st = admin
        .send(reqwest::Method::PUT, "/api/v1/acme", Some(json!({"agree_terms": true, "contact_email": "ops@example.com"})), &[])
        .await
        .ok(200)
        .body;
    assert_eq!(st["ready"], true, "{st}");

    // Developers can't order; wildcards are refused (HTTP-01 can't prove them).
    assert_eq!(dev.post("/api/v1/acme/orders", json!({"hosts": ["shop.example.com"]})).await.status, 403);
    assert_eq!(op.post("/api/v1/acme/orders", json!({"hosts": ["*.example.com"]})).await.status, 422);

    // Issue. The proxy has no route for the name yet: the challenge is answered before routing.
    let order = op.post("/api/v1/acme/orders", json!({"hosts": ["Shop.Example.com"]})).await.ok(202).body;
    assert_eq!(order["hosts"], json!(["shop.example.com"]));
    let order = wait_order(&op, order["id"].as_str().unwrap()).await;
    assert_eq!(order["status"], "valid", "{order}");
    let cert_id = order["certificate_id"].as_str().unwrap().to_string();
    let certs = op.get("/api/v1/certificates").await.ok(200).body;
    let cert = certs.as_array().unwrap().iter().find(|c| c["id"] == cert_id.as_str()).unwrap().clone();
    assert_eq!(cert["source"], "acme");
    assert!(cert["issuer"].as_str().unwrap().contains("Pebble"), "{cert}");
    assert!(!certs.to_string().contains("PRIVATE KEY"));
    // the challenge answer is gone from the proxy once the order is done
    let (st, _) = env.proxy.get("shop.example.com", "/.well-known/acme-challenge/anything").await;
    assert_eq!(st, 503, "no snapshot yet: unknown tokens fall through to routing");

    // Use it on a site and go live: HTTPS works with Pebble's issuing root.
    let b = backend("shop").await;
    admin.allow_loopback_upstreams().await;
    dev.send(
        reqwest::Method::PUT,
        "/api/v1/sites",
        Some(json!({"host": "shop.example.com", "certificate_id": cert_id, "https_only": true,
                    "paths": [{"prefix": "/", "servers": [b.addr.to_string()]}]})),
        &[],
    )
    .await
    .ok(200);
    let (_, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "{job}");
    let root = pebble_http.get(format!("https://localhost:{acme_mgmt}/roots/0")).send().await.unwrap().text().await.unwrap();
    let https = env.proxy.https;
    let fetch = || {
        let c = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(root.as_bytes()).unwrap())
            .resolve("shop.example.com", https)
            .build()
            .unwrap();
        async move { c.get(format!("https://shop.example.com:{}/", https.port())).send().await }
    };
    let r = fetch().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["backend"], "shop");
    let site = dev.get("/api/v1/sites/shop.example.com").await.ok(200).body;
    assert_eq!((site["status"].as_str(), site["certificate"]["source"].as_str()), (Some("live"), Some("acme")));

    // Renewal: the 20-day certificate is due. A new version is stored, the site shows a
    // change waiting to go live, and an event asks for it; the old version still serves.
    rustgate_controller::services::acme::renew_due(env.state.clone()).await.unwrap();
    let renewal = eventually(90, || async {
        let list = op.get("/api/v1/acme/orders").await.ok(200).body;
        list.as_array().unwrap().iter().find(|o| o["purpose"] == "renew" && o["status"] != "pending").cloned()
    })
    .await;
    assert_eq!(renewal["status"], "valid", "{renewal}");
    assert_eq!(renewal["certificate_id"], cert_id.as_str());
    let certs = op.get("/api/v1/certificates").await.ok(200).body;
    assert_eq!(certs.as_array().unwrap().iter().find(|c| c["id"] == cert_id.as_str()).unwrap()["version"], 2);
    assert_eq!(dev.get("/api/v1/sites/shop.example.com").await.ok(200).body["status"], "changed");
    let renewed: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM events WHERE kind = 'certificate.renewed'").fetch_one(&env.state.db).await.unwrap();
    assert_eq!(renewed.0, 1);
    // a second sweep does not start another renewal for the fresh version
    rustgate_controller::services::acme::renew_due(env.state.clone()).await.unwrap();
    let (_, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "{job}");
    assert_eq!(dev.get("/api/v1/sites/shop.example.com").await.ok(200).body["status"], "live");
    assert_eq!(fetch().await.unwrap().status().as_u16(), 200);

    // Failure: the name resolves somewhere the gateway isn't listening. The order fails with
    // a code the console explains; the CA's text is kept as data.
    pebble_http
        .post(format!("http://127.0.0.1:{mgmt}/add-a"))
        .json(&json!({"host": "broken.example.com.", "addresses": ["127.0.0.2"]}))
        .send()
        .await
        .unwrap();
    let order = op.post("/api/v1/acme/orders", json!({"hosts": ["broken.example.com"]})).await.ok(202).body;
    let order = wait_order(&op, order["id"].as_str().unwrap()).await;
    assert_eq!(order["status"], "failed", "{order}");
    assert_eq!(order["error_code"], "acme_unreachable", "{order}");

    let audit: Vec<(String, String)> =
        sqlx::query_as("SELECT action, result FROM audit_log WHERE action LIKE 'acme.%' OR action LIKE 'certificates.%' ORDER BY at")
            .fetch_all(&env.state.db)
            .await
            .unwrap();
    for want in
        [("acme.terms", "succeeded"), ("certificates.issue", "succeeded"), ("certificates.renew", "succeeded"), ("acme.order", "failed")]
    {
        assert!(audit.iter().any(|(a, r)| a == want.0 && r == want.1), "missing {want:?} in {audit:?}");
    }
}
