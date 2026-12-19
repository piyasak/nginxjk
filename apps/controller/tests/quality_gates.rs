//! Section 7 quality-gate measurements, scaled down by default so they run in `make test`.
//! Set RUSTGATE_QG_FULL=1 for the PRD sizes (100 valid + 20 invalid updates, 10,000 requests,
//! a 5-minute WebSocket, 100 events/s for 10 minutes). Each test prints one `QG_RESULT` JSON
//! line that docs/pilot-report.md quotes. Numbers from a shared CI or laptop host are not
//! representative of the dedicated pilot host the PRD specifies.
mod common;

use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

fn full() -> bool {
    std::env::var("RUSTGATE_QG_FULL").map(|v| v == "1").unwrap_or(false)
}

/// WebSocket echo backend that also answers plain HTTP health probes.
async fn ws_backend() -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(s).await {
                    while let Some(Ok(m)) = ws.next().await {
                        if m.is_text() && ws.send(Message::Text(format!("echo:{}", m.to_text().unwrap()))).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Controller as a separate OS process so the test can stop it.
struct ControllerProcess {
    child: Child,
    base: String,
}

impl Drop for ControllerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start_controller_process(dir: &std::path::Path, url: &str, proxy: &Proxy) -> ControllerProcess {
    let bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_rustgate-controller"));
    let key = dir.join("master.key");
    std::fs::write(&key, hex::encode(rand::random::<[u8; 32]>())).unwrap();
    let port = free_port();
    let child = Command::new(bin)
        .args(["--database-url", url, "--listen", &format!("127.0.0.1:{port}"), "--agent-listen", &format!("127.0.0.1:{}", free_port())])
        .args(["--master-key-file", key.to_str().unwrap(), "--proxy-admin-url", &proxy.admin_url()])
        .args(["--proxy-admin-ca-file", proxy.admin_ca.to_str().unwrap()])
        .args(["--proxy-admin-token-file", dir.join("proxy-token").to_str().unwrap(), "--profile", "pilot"])
        .args(["--cookie-secure", "false", "--proxy-poll-secs", "1"])
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Owned by the guard from here on, so it is killed and reaped on every path.
    let p = ControllerProcess { child, base: format!("http://127.0.0.1:{port}") };
    for _ in 0..150 {
        if http().get(format!("{}/readyz", p.base)).send().await.map(|r| r.status() == 200).unwrap_or(false) {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("controller process did not become ready");
}

async fn publish(admin: &Api) -> Value {
    let (_, job) = admin.publish_current().await;
    job
}

async fn set_route_pool(admin: &Api, route: &str, pool: &str) {
    let r = admin.get(&format!("/api/v1/routes/{route}")).await;
    admin.patch(&format!("/api/v1/routes/{route}"), json!({"pool_id": pool}), &r.etag()).await.ok(200);
}

/// Hammer a route with keep-alive requests from `workers` tasks until `stop`; count failures.
fn load(
    proxy: std::net::SocketAddr,
    host: &'static str,
    stop: Arc<AtomicBool>,
    limit: u64,
) -> (Arc<AtomicU64>, Arc<AtomicU64>, Vec<tokio::task::JoinHandle<()>>) {
    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let handles = (0..4)
        .map(|_| {
            let (ok, failed, stop) = (ok.clone(), failed.clone(), stop.clone());
            tokio::spawn(async move {
                let c = http();
                while !stop.load(Ordering::Relaxed) && ok.load(Ordering::Relaxed) + failed.load(Ordering::Relaxed) < limit {
                    match c.get(format!("http://{proxy}/qg")).header("host", host).send().await {
                        Ok(r) if r.status() == 200 => ok.fetch_add(1, Ordering::Relaxed),
                        _ => failed.fetch_add(1, Ordering::Relaxed),
                    };
                }
            })
        })
        .collect();
    (ok, failed, handles)
}

/// QG proxy continuity: valid and invalid route updates while a WebSocket stays open and a
/// stable route serves traffic; then the controller process is stopped and serving continues.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qg_proxy_continuity_through_updates_and_controller_stop() {
    let Some((_pool, url)) = rustgate_storage::testing::fresh_db().await else { return };
    let (valid, invalid, requests, ws_secs) = if full() { (100, 20, 10_000u64, 300u64) } else { (12, 4, 1_000, 8) };
    let tmp = tempfile::tempdir().unwrap();
    let proxy = start_proxy(tmp.path()).await;
    let controller = start_controller_process(tmp.path(), &url, &proxy).await;
    let admin = Api::bootstrap_at(&controller.base).await;
    let gw = admin.get("/api/v1/gateways").await.ok(200).body[0]["id"].as_str().unwrap().to_string();
    let g = admin.get(&format!("/api/v1/gateways/{gw}")).await;
    admin.patch(&format!("/api/v1/gateways/{gw}"), json!({"approved_networks": ["127.0.0.0/8"]}), &g.etag()).await.ok(200);

    let a = backend("alpha").await;
    let b = backend("beta").await;
    let ws = ws_backend().await;
    let no_health =
        json!({"enabled": false, "path": "/", "interval_ms": 5000, "timeout_ms": 1000, "healthy_threshold": 2, "unhealthy_threshold": 3});
    let pa = admin.post("/api/v1/pools", json!({"name": "a", "targets": [a.addr.to_string()]})).await.ok(201).id();
    let pb = admin.post("/api/v1/pools", json!({"name": "b", "targets": [b.addr.to_string()]})).await.ok(201).id();
    let pw = admin.post("/api/v1/pools", json!({"name": "ws", "targets": [ws.to_string()], "health": no_health})).await.ok(201).id();
    admin.post("/api/v1/routes", json!({"host": "stable.qg", "prefix": "/", "pool_id": pa})).await.ok(201);
    admin.post("/api/v1/routes", json!({"host": "ws.qg", "prefix": "/", "pool_id": pw, "websocket": true})).await.ok(201);
    let churn = admin.post("/api/v1/routes", json!({"host": "churn.qg", "prefix": "/", "pool_id": pa})).await.ok(201).id();
    assert_eq!(publish(&admin).await["status"], "succeeded");
    let bad_pool = admin.post("/api/v1/pools", json!({"name": "blocked", "targets": ["169.254.169.254:80"]})).await.ok(201).id();

    // WebSocket held open for the whole run, exchanging a message every 200 ms.
    let mut req =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!("ws://{}/ws", proxy.http)).unwrap();
    req.headers_mut().insert("host", "ws.qg".parse().unwrap());
    let (mut socket, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
    assert_eq!(resp.status(), 101);
    let ws_deadline = Instant::now() + Duration::from_secs(ws_secs);
    let ws_task = tokio::spawn(async move {
        let (mut sent, mut failures) = (0u64, 0u64);
        while Instant::now() < ws_deadline {
            sent += 1;
            let ok = socket.send(Message::Text(format!("m{sent}"))).await.is_ok()
                && matches!(tokio::time::timeout(Duration::from_secs(5), socket.next()).await,
                    Ok(Some(Ok(m))) if m.to_text().map(|t| t == format!("echo:m{sent}")).unwrap_or(false));
            if !ok {
                failures += 1;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        (sent, failures)
    });

    let stop = Arc::new(AtomicBool::new(false));
    // Load runs for the whole update period and until at least `requests` were sent.
    let (ok, failed, handles) = load(proxy.http, "stable.qg", stop.clone(), u64::MAX);
    let started = Instant::now();
    let (mut applied, mut rejected) = (0, 0);
    for i in 0..valid {
        set_route_pool(&admin, &churn, if i % 2 == 0 { &pb } else { &pa }).await;
        assert_eq!(publish(&admin).await["status"], "succeeded");
        applied += 1;
        if i % (valid / invalid).max(1) == 0 && rejected < invalid {
            // Invalid candidate: point churn at a blocked destination; publishing is refused.
            set_route_pool(&admin, &churn, &bad_pool).await;
            let active = admin.get("/api/v1/gateways").await.body[0]["active_revision"].as_i64().unwrap();
            let rev = admin.post("/api/v1/revisions", json!({"expected_active_revision": active})).await.ok(201).body;
            assert_eq!(rev["status"], "invalid");
            assert_eq!(admin.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev["id"]})).await.status, 409);
            rejected += 1;
            set_route_pool(&admin, &churn, &pa).await;
        }
    }
    let update_secs = started.elapsed().as_secs_f64();
    while ok.load(Ordering::Relaxed) + failed.load(Ordering::Relaxed) < requests {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.await.unwrap();
    }
    let (ws_sent, ws_failures) = ws_task.await.unwrap();
    let phase1 = (ok.load(Ordering::Relaxed), failed.load(Ordering::Relaxed));

    // Phase 2: stop the controller; the proxy keeps serving its last active revision.
    drop(controller);
    let stop2 = Arc::new(AtomicBool::new(false));
    let (ok2, failed2, handles2) = load(proxy.http, "stable.qg", stop2.clone(), requests);
    for h in handles2 {
        h.await.unwrap();
    }
    let phase2 = (ok2.load(Ordering::Relaxed), failed2.load(Ordering::Relaxed));
    let churn_after = proxy.get("churn.qg", "/").await;

    println!(
        "QG_RESULT {}",
        json!({"gate": "proxy_continuity", "full": full(), "valid_updates": applied, "invalid_rejected": rejected,
               "update_secs": update_secs, "requests": phase1.0 + phase1.1, "request_failures": phase1.1,
               "ws_messages": ws_sent, "ws_failures": ws_failures, "ws_secs": ws_secs,
               "controller_stopped_requests": phase2.0 + phase2.1, "controller_stopped_failures": phase2.1})
    );
    assert_eq!(phase1.1, 0, "configuration-induced HTTP failures");
    assert_eq!(ws_failures, 0, "WebSocket interrupted");
    assert_eq!(phase2.1, 0, "failures with the controller stopped");
    assert_eq!(churn_after.0, 200);
}

/// QG alerting: sustained qualifying events through the real mTLS collector endpoint; p95
/// from receipt to alert persistence; a full replay creates no duplicate evidence links.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qg_alerting_latency_and_replay_dedupe() {
    let Some(env) = start("pilot").await else { return };
    let (rate, secs) = if full() { (100usize, 600u64) } else { (100, 10) };
    let admin = Api::bootstrap(&env).await;
    let cluster = admin.post("/api/v1/clusters", json!({"name": "qg", "environment": "production"})).await.ok(201).id();
    let tok = admin.post(&format!("/api/v1/clusters/{cluster}/enrollment-tokens"), json!({"kind": "collector"})).await.ok(201).body;
    let controller = format!("https://127.0.0.1:{}", env.agent_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let id = rustgate_agent::client::enroll(
        &controller,
        tok["ca_pem"].as_str().unwrap(),
        tok["token"].as_str().unwrap(),
        "collector",
        "qg",
        dir.path(),
    )
    .await
    .unwrap();
    let client = rustgate_agent::client::mtls_client(&id).unwrap();
    let source_id = format!("collector:{}", id.identity_id);
    let cluster_id: uuid::Uuid = cluster.parse().unwrap();

    let make = |n: usize| rustgate_contracts::events::EventEnvelope {
        source_id: source_id.clone(),
        event_id: format!("qg-{n}"),
        observed_at: chrono::Utc::now(),
        cluster_id: Some(cluster_id),
        service_id: None,
        node: Some("worker-1".into()),
        route_id: None,
        request_id: None,
        kind: "runtime.unexpected_shell".into(),
        source: "falco".into(),
        severity: Some("critical".into()),
        simulated: false,
        attributes: json!({"container_id": format!("c{:06}", n % 500), "container_name": "qg", "process": "sh"}),
    };
    let mut sent = Vec::new();
    let start_at = Instant::now();
    let mut n = 0;
    for batch in 0..secs * 10 {
        // 10 batches per second keeps the rate smooth.
        {
            let events: Vec<_> = (0..rate / 10)
                .map(|_| {
                    n += 1;
                    make(n)
                })
                .collect();
            sent.extend(events.iter().cloned());
            let r = client
                .post(format!("{controller}/agent/v1/events"))
                .json(&rustgate_contracts::events::EventBatch { events, dropped_since_last: 0, spool_bytes: 0 })
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
            let target = Duration::from_millis((batch + 1) * 100);
            if let Some(wait) = target.checked_sub(start_at.elapsed()) {
                tokio::time::sleep(wait).await;
            }
        }
    }
    let send_secs = start_at.elapsed().as_secs_f64();
    let db = &env.state.db;
    // Every qualifying event must be linked as evidence (alerts are grouped per container).
    eventually(60, || async {
        let (linked,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM alert_evidence WHERE source_id = $1").bind(&source_id).fetch_one(db).await.unwrap();
        (linked as usize == sent.len()).then_some(())
    })
    .await;
    // Latency per event: receipt (events.received_at) to evidence persistence (added_at).
    let (p50, p95, max): (f64, f64, f64) = sqlx::query_as(
        "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY d), percentile_cont(0.95) WITHIN GROUP (ORDER BY d), MAX(d) FROM (
           SELECT EXTRACT(EPOCH FROM (ae.added_at - e.received_at))::float8 AS d
           FROM alert_evidence ae JOIN events e ON e.id = ae.event_pk WHERE ae.source_id = $1) t",
    )
    .bind(&source_id)
    .fetch_one(db)
    .await
    .unwrap();

    // Replay the whole batch: all duplicates, no new evidence links.
    let mut duplicates = 0;
    for chunk in sent.chunks(500) {
        let r: Value = client
            .post(format!("{controller}/agent/v1/events"))
            .json(&rustgate_contracts::events::EventBatch { events: chunk.to_vec(), dropped_since_last: 0, spool_bytes: 0 })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        duplicates += r["duplicates"].as_u64().unwrap() as usize;
    }
    let (linked,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM alert_evidence WHERE source_id = $1").bind(&source_id).fetch_one(db).await.unwrap();
    let (dupe_links,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM (SELECT alert_id, source_id, event_id FROM alert_evidence GROUP BY 1,2,3 HAVING COUNT(*) > 1) d",
    )
    .fetch_one(db)
    .await
    .unwrap();
    println!(
        "QG_RESULT {}",
        json!({"gate": "alerting", "full": full(), "events": sent.len(), "send_secs": send_secs, "rate_per_sec": sent.len() as f64 / send_secs,
               "p50_secs": p50, "p95_secs": p95, "max_secs": max, "replayed": sent.len(), "replay_duplicates": duplicates,
               "evidence_links": linked, "duplicate_links": dupe_links})
    );
    assert!(p95 < 10.0, "p95 {p95}s exceeds the 10 s target");
    assert_eq!(duplicates, sent.len());
    assert_eq!(linked as usize, sent.len());
    assert_eq!(dupe_links, 0);
}
