//! Real HTTP path tests through the Pingora proxy process (PX-01, PX-02, PX-04, PX-06).

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::*;
use rustgate_contracts::snapshot::{PolicySpec, SnapshotEnvelope};
use serde_json::Value;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn m1_not_ready_until_snapshot_then_round_robin_two_backends() {
    let a = backend("a").await;
    let b = backend("b").await;
    let p = Proxy::start().await;
    // readiness false without a snapshot
    let r = client().get(format!("http://{}/readyz", p.admin)).send().await.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(p.get("shop.test", "/").await.status(), 503);

    let snap = snapshot(1, vec![route(100, "shop.test", "/", 10)], vec![pool(10, &[a.address(), b.address()])]);
    let r = p.activate(&snap).await;
    assert_eq!(r.status(), 200, "{:?}", r.text().await);
    let mut seen = HashSet::new();
    for _ in 0..6 {
        let resp = p.get("shop.test", "/orders?id=7").await;
        assert_eq!(resp.status(), 200);
        let rid = resp.headers().get("x-request-id").unwrap().to_str().unwrap().to_string();
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["uri"], "/orders?id=7", "path and query preserved");
        assert_eq!(v["x_request_id"], rid, "request id forwarded and returned");
        assert_eq!(v["host"], "shop.test", "host preserved");
        seen.insert(v["backend"].as_str().unwrap().to_string());
    }
    assert_eq!(seen.len(), 2, "both fixture backends received traffic");
    assert!(a.hits.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    assert!(b.hits.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    let st = p.status().await;
    assert_eq!(st["ready"], true);
    assert_eq!(st["active_revision"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn px01_matching_rules_and_unknown_host() {
    let a = backend("root").await;
    let b = backend("api").await;
    let p = Proxy::start().await;
    let mut api = route(101, "shop.test", "/api", 11);
    api.strip_prefix = true;
    let snap = snapshot(
        1,
        vec![route(100, "shop.test", "/", 10), api],
        vec![pool(10, &[a.address()]), pool(11, &[b.address()])],
    );
    assert_eq!(p.activate(&snap).await.status(), 200);
    let v: Value = p.get("shop.test", "/api/orders").await.json().await.unwrap();
    assert_eq!(v["backend"], "api");
    assert_eq!(v["uri"], "/orders", "explicit prefix stripping");
    let v: Value = p.get("shop.test", "/apiary").await.json().await.unwrap();
    assert_eq!(v["backend"], "root", "/api never wins for /apiary");
    let v: Value = p.get("SHOP.TEST:8080", "/x").await.json().await.unwrap();
    assert_eq!(v["backend"], "root", "host match is case-insensitive and port-agnostic");
    assert_eq!(p.get("unknown.test", "/").await.status(), 404);
    assert_eq!(p.get("bad_host!", "/").await.status(), 400);
    // ambiguous encodings rejected before matching (raw request to avoid client normalization)
    for raw in ["/a/%2e%2e/etc", "/a%2fb", "/a/../b"] {
        let resp = raw_get(p.http, "shop.test", raw).await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{raw}: {resp}");
    }
}

async fn raw_get(addr: std::net::SocketAddr, host: &str, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn px06_rejected_snapshot_keeps_active_revision() {
    let a = backend("v1").await;
    let b = backend("v2").await;
    let p = Proxy::start().await;
    let good = snapshot(1, vec![route(100, "shop.test", "/", 10)], vec![pool(10, &[a.address()])]);
    assert_eq!(p.activate(&good).await.status(), 200);

    // duplicate normalized host/prefix
    let dup = snapshot(
        2,
        vec![route(100, "shop.test", "/", 10), route(101, "shop.test", "/", 11)],
        vec![pool(10, &[a.address()]), pool(11, &[b.address()])],
    );
    let r = p.activate(&dup).await;
    assert_eq!(r.status(), 422);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["code"], "invalid_snapshot");

    // tampered digest
    let mut env = SnapshotEnvelope {
        digest: good.digest(),
        snapshot: good.clone(),
    };
    env.snapshot.revision = 3;
    env.snapshot.pools[0].targets[0].address = b.address();
    assert_eq!(p.put_envelope(&env).await.status(), 422);

    // still serving revision 1
    let v: Value = p.get("shop.test", "/").await.json().await.unwrap();
    assert_eq!(v["backend"], "v1");
    let st = p.status().await;
    assert_eq!(st["active_revision"], 1);
    assert_eq!(st["rejected_snapshots"], 2);

    // new revision applies to new requests; rollback is a new revision with old content
    let v2 = snapshot(2, vec![route(100, "shop.test", "/", 11)], vec![pool(11, &[b.address()])]);
    assert_eq!(p.activate(&v2).await.status(), 200);
    let v: Value = p.get("shop.test", "/").await.json().await.unwrap();
    assert_eq!(v["backend"], "v2");
    let mut rollback = good.clone();
    rollback.revision = 3;
    assert_eq!(p.activate(&rollback).await.status(), 200);
    let v: Value = p.get("shop.test", "/").await.json().await.unwrap();
    assert_eq!(v["backend"], "v1");
    assert_eq!(p.status().await["active_revision"], 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn px02_health_removal_restore_and_503() {
    let a = backend("a").await;
    let b = backend("b").await;
    let p = Proxy::start().await;
    let snap = snapshot(1, vec![route(100, "shop.test", "/", 10)], vec![pool(10, &[a.address(), b.address()])]);
    assert_eq!(p.activate(&snap).await.status(), 200);

    b.healthy.store(false, std::sync::atomic::Ordering::SeqCst);
    let removed = wait_until(
        || async {
            let st = p.status().await;
            st["targets"].as_array().unwrap().iter().any(|t| t["address"] == b.address() && t["healthy"] == false)
        },
        10,
    )
    .await;
    assert!(removed, "b removed after failed probes");
    let st = p.status().await;
    let tb = st["targets"].as_array().unwrap().iter().find(|t| t["address"] == b.address()).unwrap().clone();
    assert!(tb["consecutive_failures"].as_u64().unwrap() >= 3);
    for _ in 0..4 {
        let v: Value = p.get("shop.test", "/").await.json().await.unwrap();
        assert_eq!(v["backend"], "a");
    }
    a.healthy.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(wait_until(|| async { p.get("shop.test", "/").await.status() == 503 }, 10).await, "503 when all unhealthy");

    b.healthy.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(wait_until(|| async { p.get("shop.test", "/").await.status() == 200 }, 10).await, "restored after successes");
    let st = p.status().await;
    let tb = st["targets"].as_array().unwrap().iter().find(|t| t["address"] == b.address()).unwrap().clone();
    assert!(tb["consecutive_successes"].as_u64().unwrap() >= 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn px02_502_on_connection_failure_504_on_timeout_no_replay() {
    let slow = backend("slow").await;
    let dead_port = free_port();
    let p = Proxy::start().await;
    let mut dead = pool(10, &[format!("127.0.0.1:{dead_port}")]);
    dead.health.enabled = false;
    let mut slowp = pool(11, &[slow.address()]);
    slowp.health.enabled = false;
    slowp.timeouts.response_header_ms = 500;
    let snap = snapshot(
        1,
        vec![route(100, "dead.test", "/", 10), route(101, "slow.test", "/", 11)],
        vec![dead, slowp],
    );
    assert_eq!(p.activate(&snap).await.status(), 200);
    assert_eq!(p.get("dead.test", "/").await.status(), 502);
    let r = p.get("slow.test", "/slow").await;
    assert_eq!(r.status(), 504);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = slow.hits.load(std::sync::atomic::Ordering::SeqCst);
    let r = client().post(p.url("/slow")).header("host", "slow.test").body("order").send().await.unwrap();
    assert_eq!(r.status(), 504);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let after = slow.hits.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after - before, 1, "non-idempotent request delivered once, never replayed");
}

#[tokio::test(flavor = "multi_thread")]
async fn px04_cidr_rate_limit_and_forged_forwarding() {
    let a = backend("a").await;
    let p = Proxy::start().await;
    let mut snap = snapshot(
        1,
        vec![route(100, "open.test", "/", 10), route(101, "deny.test", "/", 10)],
        vec![pool(10, &[a.address()])],
    );
    snap.routes[0].policy_id = Some(Uuid::from_u128(50));
    snap.routes[1].policy_id = Some(Uuid::from_u128(51));
    snap.policies = vec![
        PolicySpec {
            id: Uuid::from_u128(50),
            name: "rl".into(),
            allow_cidrs: vec![],
            deny_cidrs: vec![],
            rate_per_sec: Some(1),
            burst: Some(3),
        },
        PolicySpec {
            id: Uuid::from_u128(51),
            name: "office-only".into(),
            allow_cidrs: vec!["10.0.0.0/8".parse().unwrap()],
            deny_cidrs: vec![],
            rate_per_sec: None,
            burst: None,
        },
    ];
    assert_eq!(p.activate(&snap).await.status(), 200);
    // forged forwarding header from an untrusted client does not change identity
    let r = client()
        .get(p.url("/"))
        .header("host", "deny.test")
        .header("x-forwarded-for", "10.1.1.1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let mut codes = vec![];
    for _ in 0..5 {
        codes.push(p.get("open.test", "/").await.status().as_u16());
    }
    assert_eq!(&codes[..3], &[200, 200, 200]);
    assert!(codes[3..].contains(&429), "{codes:?}");
    // upstream sees the real peer as client, not the forged value
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let v: Value = client()
        .get(p.url("/"))
        .header("host", "open.test")
        .header("x-forwarded-for", "6.6.6.6")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["x_forwarded_for"], "127.0.0.1");
}

#[tokio::test(flavor = "multi_thread")]
async fn px02_request_body_limit() {
    let a = backend("a").await;
    let p = Proxy::start().await;
    let mut pl = pool(10, &[a.address()]);
    pl.max_body_bytes = 1024;
    let snap = snapshot(1, vec![route(100, "up.test", "/", 10)], vec![pl]);
    assert_eq!(p.activate(&snap).await.status(), 200);
    let r = client().post(p.url("/")).header("host", "up.test").body(vec![b'x'; 2048]).send().await.unwrap();
    assert_eq!(r.status(), 413);
    let r = client().post(p.url("/")).header("host", "up.test").body(vec![b'x'; 512]).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_loads_verified_snapshot_and_refuses_corrupt_one() {
    let a = backend("a").await;
    let tmp = tempfile::tempdir().unwrap();
    {
        let p = Proxy::start_in(tmp.path().to_path_buf()).await;
        let snap = snapshot(4, vec![route(100, "shop.test", "/", 10)], vec![pool(10, &[a.address()])]);
        assert_eq!(p.activate(&snap).await.status(), 200);
    }
    {
        let p = Proxy::start_in(tmp.path().to_path_buf()).await;
        assert_eq!(p.get("shop.test", "/").await.status(), 200, "serves persisted snapshot without controller");
        assert_eq!(p.status().await["active_revision"], 4);
    }
    // corrupt the persisted snapshot: proxy must refuse it and report not ready
    let path = tmp.path().join("state/snapshot.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    v["snapshot"]["revision"] = 99.into();
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let p = Proxy::start_in(tmp.path().to_path_buf()).await;
    let r = client().get(format!("http://{}/readyz", p.admin)).send().await.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(p.get("shop.test", "/").await.status(), 503);
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_api_requires_token() {
    let p = Proxy::start().await;
    let r = client().get(format!("http://{}/v1/status", p.admin)).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = client().get(format!("http://{}/v1/status", p.admin)).bearer_auth("wrong").send().await.unwrap();
    assert_eq!(r.status(), 401);
}
