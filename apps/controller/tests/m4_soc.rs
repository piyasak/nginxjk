//! M4: telemetry over mTLS, rules, alert grouping, incidents, signed webhooks,
//! coverage gaps and configuration drift.
mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use hmac::{Hmac, Mac};
use rustgate_agent::client::{enroll, mtls_client};
use rustgate_agent::runner::Agent;
use rustgate_agent::swarm::FixtureSwarm;
use rustgate_collector::spool::Spool;
use rustgate_collector::Collector;
use serde_json::{json, Value};
use sha2::Sha256;

fn falco_shell(service: &str, n: u32) -> String {
    json!({
        "uuid": format!("falco-evt-{n}"),
        "time": chrono::Utc::now().to_rfc3339(),
        "rule": "Terminal shell in container",
        "priority": "Warning",
        "output": format!("Shell spawned in container {service} (user=root) Authorization: Bearer abcdef123456"),
        "hostname": "worker-1",
        "output_fields": {
            "container.id": "0123456789ab",
            "container.name": format!("{service}.1.xyz"),
            "container.label.com.docker.swarm.service.name": service,
            "proc.cmdline": "bash -c export API_KEY=supersecret",
            "user.name": "root"
        }
    })
    .to_string()
}

async fn enrolled_collector(env: &Env, admin: &Api, cluster: &str) -> Collector {
    let tok = admin.post(&format!("/api/v1/clusters/{cluster}/enrollment-tokens"), json!({"kind": "collector"})).await.ok(201).body;
    let controller = format!("https://127.0.0.1:{}", env.agent_addr.port());
    let dir = tempfile::tempdir().unwrap().keep();
    let id =
        enroll(&controller, tok["ca_pem"].as_str().unwrap(), tok["token"].as_str().unwrap(), "collector", "falco-w1", &dir).await.unwrap();
    Collector {
        controller,
        http: mtls_client(&id).unwrap(),
        source_id: format!("collector:{}", id.identity_id),
        node: Some("worker-1".into()),
    }
}

/// Minimal HTTPS webhook receiver: fails the first `fail_first` deliveries with 500.
async fn webhook_receiver(cert: &(String, String), fail_first: usize) -> (u16, Arc<Mutex<Vec<(axum::http::HeaderMap, String)>>>) {
    use axum::routing::post;
    let seen: Arc<Mutex<Vec<(axum::http::HeaderMap, String)>>> = Arc::default();
    let s2 = seen.clone();
    let app = axum::Router::new().route(
        "/hook",
        post(move |headers: axum::http::HeaderMap, body: String| {
            let seen = s2.clone();
            async move {
                let mut v = seen.lock().unwrap();
                v.push((headers, body));
                if v.len() <= fail_first {
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    axum::http::StatusCode::OK
                }
            }
        }),
    );
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert.0.as_bytes()).collect::<Result<_, _>>().unwrap();
    let key = rustls_pemfile::private_key(&mut cert.1.as_bytes()).unwrap().unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let svc = hyper_util::service::TowerToHyperService::new(tower::ServiceExt::map_request(
                        app,
                        |r: hyper::Request<hyper::body::Incoming>| r.map(axum::body::Body::new),
                    ));
                    let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });
    (port, seen)
}

/// SOC-01/02/03/05/06: Falco → collector spool → mTLS → dedupe → RUN-01 → signed webhook
/// with retries; secrets in log text are redacted end to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soc_falco_to_alert_dedupe_redaction_and_signed_webhook() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let (port, seen) = webhook_receiver(&env.webhook_cert, 2).await;
    let hook = admin
        .post("/api/v1/webhooks", json!({"name": "soc", "url": format!("https://localhost:{port}/hook"), "min_severity": "high"}))
        .await
        .ok(201)
        .body;
    let secret = hook["signing_secret"].as_str().unwrap().to_string();
    // Non-allowlisted and non-HTTPS webhooks are refused.
    assert_eq!(admin.post("/api/v1/webhooks", json!({"name": "x", "url": "http://localhost/hook"})).await.status, 422);
    assert_eq!(admin.post("/api/v1/webhooks", json!({"name": "x", "url": "https://evil.example/hook"})).await.status, 422);

    let cluster = admin.post("/api/v1/clusters", json!({"name": "prod", "environment": "production"})).await.ok(201).id();
    let collector = enrolled_collector(&env, &admin, &cluster).await;
    let spool_dir = tempfile::tempdir().unwrap();
    let mut spool = Spool::open(spool_dir.path(), 1 << 20).unwrap();
    let line = falco_shell("grafana", 1);
    let e = collector.normalize_line(&line).expect("falco line");
    spool.append(&[e.clone(), e.clone()]).unwrap(); // duplicate within the batch
    assert_eq!(collector.flush(&mut spool).await.unwrap(), 2);
    // Resend after "restart": deduplicated by (source_id, event_id).
    spool.append(&[e]).unwrap();
    collector.flush(&mut spool).await.unwrap();
    // Non-Falco input is skipped.
    assert!(collector.normalize_line("not json").is_none());

    let events = admin.get("/api/v1/events?kind=runtime.unexpected_shell").await.ok(200).body;
    let items = events["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "exactly one stored event after duplicates: {events}");
    let text = items[0].to_string();
    assert!(!text.contains("supersecret") && !text.contains("abcdef123456"), "secrets must be redacted: {text}");
    assert_eq!(items[0]["cluster_id"], cluster, "cluster is enforced from the collector identity");

    let alert =
        eventually(10, || async { admin.get("/api/v1/alerts?rule_id=RUN-01").await.body.as_array().and_then(|a| a.first().cloned()) })
            .await;
    assert_eq!(alert["severity"], "high");
    assert!(alert["detection_latency_secs"].as_f64().unwrap() < 60.0);
    let detail = admin.get(&format!("/api/v1/alerts/{}", alert["id"].as_str().unwrap())).await.ok(200).body;
    assert_eq!(detail["evidence"].as_array().unwrap().len(), 1);

    // A second shell event for the same entity within 15 minutes groups into the same alert.
    let e2 = collector.normalize_line(&falco_shell("grafana", 2)).unwrap();
    spool.append(&[e2]).unwrap();
    collector.flush(&mut spool).await.unwrap();
    let alerts = eventually(10, || async {
        let a = admin.get("/api/v1/alerts?rule_id=RUN-01").await.body;
        (a[0]["count"].as_i64() == Some(2)).then_some(a)
    })
    .await;
    assert_eq!(alerts.as_array().unwrap().len(), 1, "grouped by cluster|rule|entity");

    // Webhook: 2 failures, then delivered on the third attempt; signature verifies.
    let delivered = eventually(30, || async {
        let d = admin.get("/api/v1/deliveries").await.body;
        d.as_array().and_then(|v| v.iter().find(|x| x["status"] == "delivered").cloned())
    })
    .await;
    assert_eq!(delivered["attempts"], 3, "{delivered}");
    let calls = seen.lock().unwrap().clone();
    let (headers, body) = calls.last().unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    assert_eq!(headers.get("x-rustgate-signature").unwrap().to_str().unwrap(), expected);
    let payload: Value = serde_json::from_str(body).unwrap();
    assert_eq!(payload["alert"]["rule_id"], "RUN-01");
    assert!(!body.contains("supersecret"));

    // SOC metrics expose ingestion lag and source state.
    let m = admin.get("/api/v1/soc/metrics").await.ok(200).body;
    assert!(m["events_last_hour"].as_i64().unwrap() >= 2);
    assert!(m["sources"].as_array().unwrap().iter().any(|s| s["kind"] == "collector"));
}

/// TEL-01: a silent collector opens a coverage gap and alerts; heartbeat closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tel01_missing_heartbeat_opens_coverage_gap() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let cluster = admin.post("/api/v1/clusters", json!({"name": "c", "environment": "development"})).await.ok(201).id();
    let collector = enrolled_collector(&env, &admin, &cluster).await;
    let spool_dir = tempfile::tempdir().unwrap();
    let mut spool = Spool::open(spool_dir.path(), 1 << 20).unwrap();
    collector.heartbeat(&mut spool).await.unwrap();
    // Simulate 2 minutes of silence (heartbeat threshold is 90 s).
    sqlx::query("UPDATE event_sources SET last_seen_at = now() - interval '120 seconds' WHERE kind = 'collector'")
        .execute(&env.state.db)
        .await
        .unwrap();
    let alert =
        eventually(15, || async { admin.get("/api/v1/alerts?rule_id=TEL-01").await.body.as_array().and_then(|a| a.first().cloned()) })
            .await;
    assert_eq!(alert["severity"], "high");
    let m = admin.get("/api/v1/soc/metrics").await.ok(200).body;
    assert_eq!(m["coverage_gaps"], 1);
    collector.heartbeat(&mut spool).await.unwrap();
    let m = admin.get("/api/v1/soc/metrics").await.ok(200).body;
    assert_eq!(m["coverage_gaps"], 0);
}

/// SOC-04: incident lifecycle with required reasons, reopen, append-only history and audit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soc04_incident_lifecycle_and_append_only_history() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let cluster = admin.post("/api/v1/clusters", json!({"name": "c", "environment": "production"})).await.ok(201).id();
    let collector = enrolled_collector(&env, &admin, &cluster).await;
    let spool_dir = tempfile::tempdir().unwrap();
    let mut spool = Spool::open(spool_dir.path(), 1 << 20).unwrap();
    spool.append(&[collector.normalize_line(&falco_shell("api", 7)).unwrap()]).unwrap();
    collector.flush(&mut spool).await.unwrap();
    let alert = eventually(10, || async { admin.get("/api/v1/alerts").await.body.as_array().and_then(|a| a.first().cloned()) }).await;

    let inc = admin
        .post("/api/v1/incidents", json!({"title": "Shell in api", "severity": "high", "alert_ids": [alert["id"]]}))
        .await
        .ok(201)
        .body;
    let id = inc["id"].as_str().unwrap().to_string();
    assert_eq!(inc["state"], "new");
    assert_eq!(inc["cluster_id"], cluster);
    let tr = |to: &str, reason: Option<&str>, v: i64| json!({"to": to, "reason": reason, "expected_version": v});
    let mut v = inc["version"].as_i64().unwrap();
    // Invalid jump.
    assert_eq!(admin.post(&format!("/api/v1/incidents/{id}/transition"), tr("resolved", Some("x"), v)).await.status, 409);
    for to in ["triaged", "investigating"] {
        v = admin.post(&format!("/api/v1/incidents/{id}/transition"), tr(to, None, v)).await.ok(200).body["version"].as_i64().unwrap();
    }
    // Resolution needs a reason.
    assert_eq!(admin.post(&format!("/api/v1/incidents/{id}/transition"), tr("resolved", None, v)).await.status, 422);
    // Stale version is refused.
    assert_eq!(admin.post(&format!("/api/v1/incidents/{id}/transition"), tr("resolved", Some("r"), v - 1)).await.status, 412);
    v = admin
        .post(&format!("/api/v1/incidents/{id}/transition"), tr("resolved", Some("Shell was an approved debug session"), v))
        .await
        .ok(200)
        .body["version"]
        .as_i64()
        .unwrap();
    // SOC-06: time to resolution is reported once an incident is resolved.
    let m = admin.get("/api/v1/soc/metrics").await.ok(200).body;
    assert_eq!(m["resolved_incidents_30d"], 1, "{m}");
    assert!(m["resolution_p50_secs"].as_f64().unwrap() >= 0.0);
    assert_eq!(
        m["open_by_severity"]["critical"].as_i64().unwrap()
            + m["open_by_severity"]["high"].as_i64().unwrap()
            + m["open_by_severity"]["medium"].as_i64().unwrap()
            + m["open_by_severity"]["low"].as_i64().unwrap(),
        m["open_alerts"].as_i64().unwrap()
    );
    admin
        .post(&format!("/api/v1/incidents/{id}/notes"), json!({"note": "Confirmed with owner; token=abc should be redacted"}))
        .await
        .ok(200);
    v = admin.post(&format!("/api/v1/incidents/{id}/transition"), tr("closed", None, v)).await.ok(200).body["version"].as_i64().unwrap();
    // Reopen.
    let d = admin.post(&format!("/api/v1/incidents/{id}/transition"), tr("investigating", None, v)).await.ok(200).body;
    assert_eq!(d["state"], "investigating");
    let kinds: Vec<&str> = d["history"].as_array().unwrap().iter().filter_map(|h| h["kind"].as_str()).collect();
    assert_eq!(kinds, ["created", "transition", "transition", "transition", "note", "transition", "reopened"]);
    assert!(!d.to_string().contains("token=abc"), "notes are redacted");

    // History and audit are append-only at the database level.
    let upd =
        sqlx::query("UPDATE incident_history SET note = 'tampered' WHERE incident_id = $1::uuid").bind(&id).execute(&env.state.db).await;
    assert!(upd.is_err(), "incident history must be append-only");
    let del = sqlx::query("DELETE FROM audit_log").execute(&env.state.db).await;
    assert!(del.is_err(), "audit log must be append-only");
}

/// SWM-01 / EXP-01: new managers and unapproved published ports alert; approved
/// manager references do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swm01_exp01_inventory_change_detection_demo() {
    let Some(env) = start("demo").await else { return };
    let admin = Api::bootstrap(&env).await;
    let cluster = admin.post("/api/v1/clusters", json!({"name": "d", "environment": "production", "simulated": true})).await.ok(201).id();
    let tok = admin.post(&format!("/api/v1/clusters/{cluster}/enrollment-tokens"), json!({"kind": "agent"})).await.ok(201).body;
    let controller = format!("https://127.0.0.1:{}", env.agent_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let id = enroll(&controller, tok["ca_pem"].as_str().unwrap(), tok["token"].as_str().unwrap(), "agent", "a", dir.path()).await.unwrap();
    let push = |inv: rustgate_contracts::agent::Inventory| {
        let agent = Agent { controller: controller.clone(), http: mtls_client(&id).unwrap(), swarm: Arc::new(FixtureSwarm::new(inv)) };
        async move { agent.push_inventory().await.unwrap() }
    };
    use rustgate_agent::swarm::SwarmApi;
    let base = FixtureSwarm::demo().inventory().await.unwrap();
    push(base.clone()).await;
    // Approve one expected manager in advance.
    admin.post(&format!("/api/v1/clusters/{cluster}/approved-managers"), json!({"node_ref": "planned-manager"})).await.ok(204);
    let mut next = base.clone();
    let mut rogue = next.nodes[1].clone();
    rogue.external_id = "rogue".into();
    rogue.hostname = "rogue-manager".into();
    rogue.role = "manager".into();
    let mut planned = rogue.clone();
    planned.external_id = "planned".into();
    planned.hostname = "planned-manager".into();
    next.nodes.push(rogue);
    next.nodes.push(planned);
    let api = next.services.iter_mut().find(|s| s.name == "demo_api").unwrap();
    api.published_ports.push(rustgate_contracts::agent::PublishedPort {
        protocol: "tcp".into(),
        target_port: 5432,
        published_port: 5432,
        mode: "ingress".into(),
    });
    api.version += 1;
    push(next).await;
    let alerts = eventually(10, || async {
        let a = admin.get("/api/v1/alerts?include_simulated=true").await.body;
        let ids: Vec<String> = a.as_array()?.iter().filter_map(|x| x["rule_id"].as_str().map(String::from)).collect();
        (ids.contains(&"SWM-01".to_string()) && ids.contains(&"EXP-01".to_string())).then_some(a)
    })
    .await;
    let swm: Vec<&Value> = alerts.as_array().unwrap().iter().filter(|a| a["rule_id"] == "SWM-01").collect();
    assert_eq!(swm.len(), 1, "approved manager must not alert: {alerts}");
    assert!(swm[0]["entity"].as_str().unwrap().contains("rogue"));
    assert!(alerts.as_array().unwrap().iter().all(|a| a["simulated"] == true), "demo alerts are labelled simulated");
}

/// CFG-01: changing the proxy behind the controller's back raises a drift alert and the
/// overview reports drift.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cfg01_out_of_band_proxy_change_detected() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    admin.allow_loopback_upstreams().await;
    let a = backend("alpha").await;
    let pool = admin.post("/api/v1/pools", json!({"name": "p", "targets": [a.addr.to_string()]})).await.ok(201).id();
    admin.post("/api/v1/routes", json!({"host": "drift.example.test", "prefix": "/", "pool_id": pool})).await.ok(201);
    let (rev, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded");
    // Out-of-band activation of a different snapshot using the proxy admin token.
    let mut snap: rustgate_contracts::snapshot::GatewaySnapshot = serde_json::from_value(
        admin.get(&format!("/api/v1/revisions/{}", rev["id"].as_str().unwrap())).await.ok(200).body["snapshot"].clone(),
    )
    .unwrap();
    snap.revision = 99;
    snap.routes.clear();
    let r = http()
        .put(format!("http://{}/v1/snapshot", env.proxy.admin))
        .bearer_auth(PROXY_TOKEN)
        .json(&rustgate_contracts::snapshot::SnapshotEnvelope { digest: snap.digest(), snapshot: snap })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let alert =
        eventually(15, || async { admin.get("/api/v1/alerts?rule_id=CFG-01").await.body.as_array().and_then(|a| a.first().cloned()) })
            .await;
    assert_eq!(alert["severity"], "high");
    let ov = admin.get("/api/v1/overview").await.ok(200).body;
    assert_eq!(ov["gateways"][0]["sync_state"], "drift");
    tokio::time::sleep(Duration::from_millis(10)).await;
}

/// SOC-01 (demo): the built-in scenario raises RUN-01 and AUTH-01 alerts, all labelled
/// simulated, with secrets redacted from stored evidence; it does not exist outside demo.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soc01_demo_scenario_is_labelled_and_redacted() {
    let Some(env) = start("demo").await else { return };
    let admin = Api::bootstrap(&env).await;
    let r = admin.post("/api/v1/demo/events", json!({})).await.ok(200);
    assert_eq!(r.body["accepted"], 13, "{}", r.body);
    let alerts = admin.get("/api/v1/alerts").await.ok(200).body;
    let rules: Vec<&str> = alerts.as_array().unwrap().iter().map(|a| a["rule_id"].as_str().unwrap()).collect();
    assert!(rules.contains(&"RUN-01") && rules.contains(&"AUTH-01"), "{alerts}");
    assert!(alerts.as_array().unwrap().iter().all(|a| a["simulated"] == true));
    let run = alerts.as_array().unwrap().iter().find(|a| a["rule_id"] == "RUN-01").unwrap();
    let detail = admin.get(&format!("/api/v1/alerts/{}", run["id"].as_str().unwrap())).await.ok(200).body;
    let evidence = detail["evidence"].to_string();
    assert!(!evidence.contains("demo-not-a-real-secret"), "{evidence}");
    // Simulated events stay out of default searches outside demo: here demo includes them.
    let events = admin.get("/api/v1/events?kind=auth.login_failed").await.ok(200).body;
    assert!(events["items"].as_array().unwrap().iter().all(|e| e["simulated"] == true));

    let Some(pilot) = start("pilot").await else { return };
    let padmin = Api::bootstrap(&pilot).await;
    assert_eq!(padmin.post("/api/v1/demo/events", json!({})).await.status, 404);
}
