//! M3: agent enrollment over real mTLS, inventory, scale, drain, rollout and rollback.
//! The Swarm itself is the demo FixtureSwarm (simulated, labelled); the Docker adapter
//! is exercised only by `make test-swarm` against a disposable cluster.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rustgate_agent::client::{enroll, mtls_client};
use rustgate_agent::runner::Agent;
use rustgate_agent::swarm::{FixtureSwarm, SwarmApi};
use serde_json::{json, Value};

async fn service(admin: &Api, cluster: &str, name: &str) -> Value {
    let list = admin.get(&format!("/api/v1/clusters/{cluster}/services")).await.ok(200).body;
    list["items"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap_or_else(|| panic!("no service {name}")).clone()
}

async fn node(admin: &Api, cluster: &str, host: &str) -> Value {
    let list = admin.get(&format!("/api/v1/clusters/{cluster}/nodes")).await.ok(200).body;
    list["items"].as_array().unwrap().iter().find(|n| n["hostname"] == host).unwrap().clone()
}

/// SW-01..SW-06 in the demo profile with simulated inventory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sw_enroll_inventory_scale_drain_rollout_rollback_demo() {
    let Some(env) = start("demo").await else { return };
    let admin = Api::bootstrap(&env).await;
    let approver = admin.create_user(&env, "carol", "administrator").await;
    let cluster =
        admin.post("/api/v1/clusters", json!({"name": "demo", "environment": "development", "simulated": true})).await.ok(201).id();
    let tok = admin.post(&format!("/api/v1/clusters/{cluster}/enrollment-tokens"), json!({"kind": "agent"})).await.ok(201).body;
    let controller = format!("https://127.0.0.1:{}", env.agent_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let ca = tok["ca_pem"].as_str().unwrap();
    let id = enroll(&controller, ca, tok["token"].as_str().unwrap(), "agent", "agent-1", dir.path()).await.unwrap();
    // Key file is private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("identity.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // Tokens are single use.
    let reuse = enroll(&controller, ca, tok["token"].as_str().unwrap(), "agent", "agent-2", tempfile::tempdir().unwrap().path()).await;
    assert!(reuse.is_err(), "token reuse must fail");

    let swarm: Arc<dyn SwarmApi> = Arc::new(FixtureSwarm::demo());
    let agent = Agent { controller: controller.clone(), http: mtls_client(&id).unwrap(), swarm: swarm.clone() };
    agent.push_inventory().await.unwrap();
    let bg = Agent { controller: controller.clone(), http: mtls_client(&id).unwrap(), swarm: swarm.clone() };
    let handle = tokio::spawn(bg.run(Duration::from_secs(1), Duration::from_millis(200)));

    let c = admin.get(&format!("/api/v1/clusters/{cluster}")).await.ok(200).body;
    assert_eq!(c["freshness"], "fresh");
    assert_eq!(c["simulated"], true);
    assert_eq!(c["nodes"], 3);
    // One manager: majority holds but losing it loses quorum.
    assert_eq!(c["quorum"]["status"], "at_risk", "{c}");
    assert_eq!(c["quorum"]["mutation_allowed"], true);
    let nodes = admin.get(&format!("/api/v1/clusters/{cluster}/nodes")).await.ok(200).body;
    assert_eq!(nodes["simulated"], true);

    // ---- scale (SW-03)
    let web = service(&admin, &cluster, "demo_web").await;
    assert_eq!(web["replicas"], 2);
    let ch = admin
        .post("/api/v1/changes", json!({"kind": "scale", "service_id": web["id"], "replicas": 3, "expected_version": web["spec_version"]}))
        .await
        .ok(201);
    assert_eq!(ch.body["status"], "ready", "development scale needs no approval");
    let job = admin.execute(&ch.id()).await;
    assert_eq!(job["status"], "succeeded", "{job}");
    assert_eq!(job["progress"]["running"], 3);
    let web2 = service(&admin, &cluster, "demo_web").await;
    assert_eq!(web2["replicas"], 3);
    // Stale expected version is refused.
    let stale = admin
        .post("/api/v1/changes", json!({"kind": "scale", "service_id": web["id"], "replicas": 4, "expected_version": web["spec_version"]}))
        .await;
    assert_eq!(stale.status, 409, "{}", stale.body);
    // Over the limit is refused.
    let over = admin
        .post(
            "/api/v1/changes",
            json!({"kind": "scale", "service_id": web["id"], "replicas": 500, "expected_version": web2["spec_version"]}),
        )
        .await;
    assert_eq!(over.status, 422, "{}", over.body);
    // Global services cannot be scaled.
    let mon = service(&admin, &cluster, "demo_monitor").await;
    let g = admin
        .post("/api/v1/changes", json!({"kind": "scale", "service_id": mon["id"], "replicas": 2, "expected_version": mon["spec_version"]}))
        .await;
    assert_eq!(g.status, 409, "{}", g.body);

    // ---- drain (SW-04): manager refused, worker previewed, approval always required
    let mgr = node(&admin, &cluster, "demo-manager-1").await;
    let p = admin.get(&format!("/api/v1/nodes/{}/drain-preview", mgr["id"].as_str().unwrap())).await.ok(200).body;
    assert_eq!(p["allowed"], false);
    let w1 = node(&admin, &cluster, "demo-worker-1").await;
    let p = admin.get(&format!("/api/v1/nodes/{}/drain-preview", w1["id"].as_str().unwrap())).await.ok(200).body;
    assert_eq!(p["allowed"], true, "{p}");
    assert!(!p["preview"]["affected"].as_array().unwrap().is_empty());
    let drain = admin.post("/api/v1/changes", json!({"kind": "drain", "node_id": w1["id"]})).await.ok(201);
    assert_eq!(drain.body["status"], "pending_approval");
    approver.post(&format!("/api/v1/changes/{}/approve", drain.id()), json!({"digest": drain.body["digest"]})).await.ok(200);
    let job = admin.execute(&drain.id()).await;
    assert_eq!(job["status"], "succeeded", "{job}");
    let w1 = node(&admin, &cluster, "demo-worker-1").await;
    assert_eq!(w1["availability"], "drain");
    assert_eq!(w1["running_tasks"], 0);
    // Reactivate.
    let act = admin.post("/api/v1/changes", json!({"kind": "node_activate", "node_id": w1["id"]})).await.ok(201);
    assert_eq!(admin.execute(&act.id()).await["status"], "succeeded");
    assert_eq!(node(&admin, &cluster, "demo-worker-1").await["availability"], "active");

    // ---- rollout (SW-06): digest-pinned image only; rollback restores previous spec
    let api = service(&admin, &cluster, "demo_api").await;
    let unpinned = admin
        .post("/api/v1/changes", json!({"kind": "service_update", "service_id": api["id"], "image": "registry.example/demo-api:latest", "expected_version": api["spec_version"]}))
        .await;
    assert_eq!(unpinned.status, 422, "{}", unpinned.body);
    let new_image = format!("registry.example/demo-api@sha256:{}", "4".repeat(64));
    let up = admin
        .post(
            "/api/v1/changes",
            json!({"kind": "service_update", "service_id": api["id"], "image": new_image, "expected_version": api["spec_version"]}),
        )
        .await
        .ok(201);
    assert_eq!(admin.execute(&up.id()).await["status"], "succeeded");
    let api2 = service(&admin, &cluster, "demo_api").await;
    assert_eq!(api2["image"], new_image);
    assert_eq!(api2["previous_image"], api["image"]);
    let rb = admin
        .post("/api/v1/changes", json!({"kind": "service_rollback", "service_id": api["id"], "expected_version": api2["spec_version"]}))
        .await
        .ok(201);
    assert!(rb.body["payload"]["note"].as_str().unwrap().contains("does not restore application data"));
    assert_eq!(admin.execute(&rb.id()).await["status"], "succeeded");
    assert_eq!(service(&admin, &cluster, "demo_api").await["image"], api["image"]);

    // ---- revocation takes effect immediately
    let idents = admin.get(&format!("/api/v1/clusters/{cluster}/identities")).await.ok(200).body;
    let ident = idents.as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
    let r = admin.post(&format!("/api/v1/identities/{ident}/revoke"), json!({})).await;
    assert_eq!(r.status, 204);
    handle.abort();
    assert!(agent.push_inventory().await.is_err(), "revoked identity must be refused");
}

/// SW-01 / demo isolation: pilot clusters refuse simulated inventory, and simulated
/// clusters cannot be created outside the demo profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sw01_pilot_refuses_simulated_inputs() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let r = admin.post("/api/v1/clusters", json!({"name": "x", "environment": "development", "simulated": true})).await;
    assert_eq!(r.status, 422, "{}", r.body);
    let cluster = admin.post("/api/v1/clusters", json!({"name": "real", "environment": "production"})).await.ok(201).id();
    let tok = admin.post(&format!("/api/v1/clusters/{cluster}/enrollment-tokens"), json!({"kind": "agent"})).await.ok(201).body;
    let controller = format!("https://127.0.0.1:{}", env.agent_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let id = enroll(&controller, tok["ca_pem"].as_str().unwrap(), tok["token"].as_str().unwrap(), "agent", "a", dir.path()).await.unwrap();
    let agent = Agent { controller, http: mtls_client(&id).unwrap(), swarm: Arc::new(FixtureSwarm::demo()) };
    let err = agent.push_inventory().await.unwrap_err().to_string();
    assert!(err.contains("simulated"), "{err}");
    // Never synced → unknown freshness, writes blocked.
    let c = admin.get(&format!("/api/v1/clusters/{cluster}")).await.ok(200).body;
    assert_eq!(c["freshness"], "unknown");
    // Plain HTTPS without a client certificate is refused for agent endpoints.
    let anon = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(tok["ca_pem"].as_str().unwrap().as_bytes()).unwrap())
        .build()
        .unwrap();
    let r = anon.get(format!("https://127.0.0.1:{}/agent/v1/commands", env.agent_addr.port())).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

/// SW-01/SW-02: after 90 s without a sync the cluster is stale, last-known inventory is
/// retained and writes are blocked; swarm-backed pools reference discovered services only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sw01_stale_after_90s_retains_inventory_and_blocks_writes_sw02_service_pool() {
    let Some(env) = start("demo").await else { return };
    let admin = Api::bootstrap(&env).await;
    let cluster = admin.post("/api/v1/clusters", json!({"name": "s", "environment": "development", "simulated": true})).await.ok(201).id();
    let tok = admin.post(&format!("/api/v1/clusters/{cluster}/enrollment-tokens"), json!({"kind": "agent"})).await.ok(201).body;
    let controller = format!("https://127.0.0.1:{}", env.agent_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let id = enroll(&controller, tok["ca_pem"].as_str().unwrap(), tok["token"].as_str().unwrap(), "agent", "a", dir.path()).await.unwrap();
    let agent = Agent { controller, http: mtls_client(&id).unwrap(), swarm: Arc::new(FixtureSwarm::demo()) };
    agent.push_inventory().await.unwrap();
    let web = service(&admin, &cluster, "demo_web").await;

    // Section 9 step 1: an analyst can read inventory but receives 403 on scale.
    let analyst = admin.create_user(&env, "ana", "analyst").await;
    let denied = analyst
        .post("/api/v1/changes", json!({"kind": "scale", "service_id": web["id"], "replicas": 3, "expected_version": web["spec_version"]}))
        .await;
    assert_eq!(denied.status, 403, "{}", denied.body);

    // SW-02: a swarm pool needs a discovered service and a port.
    let missing = admin.post("/api/v1/pools", json!({"name": "x", "kind": "swarm", "service_port": 8080})).await;
    assert_eq!(missing.status, 422);
    let unknown =
        admin.post("/api/v1/pools", json!({"name": "x", "kind": "swarm", "service_id": uuid::Uuid::new_v4(), "service_port": 8080})).await;
    assert_eq!(unknown.status, 422);
    let pool =
        admin.post("/api/v1/pools", json!({"name": "web", "kind": "swarm", "service_id": web["id"], "service_port": 8080})).await.ok(201);
    assert_eq!(pool.body["service_id"], web["id"]);
    assert_eq!(pool.body["endpoint_mode"], "vip");

    // Age the last successful sync past the 90 s threshold.
    sqlx::query("UPDATE clusters SET last_sync_at = now() - interval '91 seconds' WHERE id = $1::uuid")
        .bind(&cluster)
        .execute(&env.state.db)
        .await
        .unwrap();
    let c = admin.get(&format!("/api/v1/clusters/{cluster}")).await.ok(200).body;
    assert_eq!(c["freshness"], "stale", "{c}");
    let services = admin.get(&format!("/api/v1/clusters/{cluster}/services")).await.ok(200).body;
    assert_eq!(services["freshness"], "stale");
    assert!(!services["items"].as_array().unwrap().is_empty(), "last-known inventory is retained");
    let blocked = admin
        .post("/api/v1/changes", json!({"kind": "scale", "service_id": web["id"], "replicas": 3, "expected_version": web["spec_version"]}))
        .await;
    assert_eq!(blocked.status, 409, "{}", blocked.body);
    assert_eq!(blocked.body["code"], "inventory_stale");
    // A fresh sync lifts the block.
    agent.push_inventory().await.unwrap();
    assert_eq!(admin.get(&format!("/api/v1/clusters/{cluster}")).await.ok(200).body["freshness"], "fresh");
}

/// PQ-01: the agent listener speaks only X25519MLKEM768. A peer that offers classical
/// groups only is refused at the handshake, before any HTTP is exchanged.
#[tokio::test]
async fn pq01_agent_listener_requires_ml_kem_768() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(env) = start("pilot").await else { return };
    let ca = env.state.pki.ca_pem.clone();
    let connect = |cfg: rustls::ClientConfig| {
        let addr = env.agent_addr;
        async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await?;
            let group = rustgate_pqtls::group_name(tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
            tls.write_all(b"GET /agent/v1/nope HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await?;
            let mut out = String::new();
            tls.read_to_string(&mut out).await.ok();
            Ok::<_, std::io::Error>((group, out))
        }
    };
    let (group, reply) = connect(rustgate_pqtls::client_config(rustgate_pqtls::KxPolicy::PqOnly, &ca, None).unwrap()).await.unwrap();
    assert_eq!(group, "X25519MLKEM768");
    assert!(reply.starts_with("HTTP/1.1 "), "{reply}");

    let classical = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519, rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let old = rustls::ClientConfig::builder_with_provider(classical)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustgate_pqtls::roots_from_pem(&ca).unwrap())
        .with_no_client_auth();
    assert!(connect(old).await.is_err(), "a classical-only client must be refused");
}
