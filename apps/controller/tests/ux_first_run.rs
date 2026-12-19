//! UX-01: a newcomer is told, at the moment they save a pool, which targets the gateway
//! would refuse and which network an administrator could approve to fix it.

mod common;

use common::*;
use serde_json::{json, Value};

fn warnings(pool: &Value) -> Vec<(String, Option<String>)> {
    pool["network_warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no network_warnings in {pool}"))
        .iter()
        .map(|w| (w["address"].as_str().unwrap().to_string(), w["suggested_network"].as_str().map(str::to_string)))
        .collect()
}

#[tokio::test]
async fn ux01_pool_reports_unapproved_targets_until_the_network_is_approved() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;

    let created = admin
        .post(
            "/api/v1/pools",
            json!({"name": "first", "targets": ["127.0.0.1:8081", "10.0.0.5:80", "169.254.169.254:80", "app.internal.test:80"]}),
        )
        .await
        .ok(201);
    // Saving still succeeds: the pool is a draft. The response says what will not work.
    let w = warnings(&created.body);
    assert_eq!(
        w,
        vec![
            ("127.0.0.1:8081".into(), Some("127.0.0.1/32".into())),
            ("10.0.0.5:80".into(), Some("10.0.0.5/32".into())),
            ("169.254.169.254:80".into(), None), // never approvable
        ],
        "names are not resolved here; the probe and proxy check them"
    );
    let reason = created.body["network_warnings"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("not in an approved network"), "{reason}");

    // The list and the single-pool read carry the same warnings.
    let id = created.id();
    let listed = admin.get("/api/v1/pools").await.ok(200);
    assert_eq!(warnings(&listed.body[0]).len(), 3);
    assert_eq!(warnings(&admin.get(&format!("/api/v1/pools/{id}")).await.ok(200).body).len(), 3);

    // After the administrator approves loopback, only the other two remain.
    admin.allow_loopback_upstreams().await;
    let after = admin.get(&format!("/api/v1/pools/{id}")).await.ok(200);
    assert_eq!(warnings(&after.body), vec![("10.0.0.5:80".into(), Some("10.0.0.5/32".into())), ("169.254.169.254:80".into(), None)]);

    // Editing the targets re-checks them.
    let patched = admin.patch(&format!("/api/v1/pools/{id}"), json!({"targets": ["127.0.0.1:8081"]}), &after.etag()).await.ok(200);
    assert!(warnings(&patched.body).is_empty());

    // A viewer is still refused the pool list: warnings do not widen who sees pools.
    let viewer = admin.create_user(&env, "watcher", "viewer").await;
    viewer.get("/api/v1/pools").await.ok(403);
}
