#![allow(dead_code)]
//! Test harness: real proxy process plus local fixture backends.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get};
use axum::{Json, Router};
use rustgate_contracts::snapshot::*;
use uuid::Uuid;

pub const TOKEN: &str = "test-admin-token-0123456789abcdef0123456789";

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn client() -> reqwest::Client {
    rustgate_pqtls::install_default();
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build().unwrap()
}

#[derive(Clone)]
pub struct Backend {
    pub name: String,
    pub addr: SocketAddr,
    pub healthy: Arc<AtomicBool>,
    pub hits: Arc<AtomicU64>,
    pub handle: Arc<tokio::task::JoinHandle<()>>,
}

impl Backend {
    pub fn address(&self) -> String {
        self.addr.to_string()
    }
    pub fn stop(&self) {
        self.handle.abort();
    }
}

#[derive(Clone)]
struct BState {
    name: String,
    healthy: Arc<AtomicBool>,
    hits: Arc<AtomicU64>,
}

async fn echo(
    State(s): State<BState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    method: axum::http::Method,
    body: String,
) -> impl IntoResponse {
    s.hits.fetch_add(1, Ordering::SeqCst);
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    Json(serde_json::json!({
        "backend": s.name,
        "method": method.as_str(),
        "uri": uri.to_string(),
        "x_forwarded_for": h("x-forwarded-for"),
        "x_request_id": h("x-request-id"),
        "host": h("host"),
        "body_len": body.len(),
    }))
}

async fn health(State(s): State<BState>) -> impl IntoResponse {
    if s.healthy.load(Ordering::SeqCst) {
        StatusCode::OK
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

async fn slow(State(s): State<BState>) -> impl IntoResponse {
    s.hits.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    "late"
}

async fn ws(ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(|mut socket| async move {
        while let Some(Ok(msg)) = socket.recv().await {
            if let Message::Text(t) = msg {
                if socket.send(Message::Text(format!("echo:{t}").into())).await.is_err() {
                    break;
                }
            }
        }
    })
}

pub async fn backend(name: &str) -> Backend {
    let healthy = Arc::new(AtomicBool::new(true));
    let hits = Arc::new(AtomicU64::new(0));
    let st = BState { name: name.into(), healthy: healthy.clone(), hits: hits.clone() };
    let app = Router::new().route("/health", get(health)).route("/slow", any(slow)).route("/ws", any(ws)).fallback(echo).with_state(st);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(l, app).await.unwrap();
    });
    Backend { name: name.into(), addr, healthy, hits, handle: Arc::new(handle) }
}

pub struct Proxy {
    pub child: Child,
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub admin: SocketAddr,
    pub dir: PathBuf,
    _tmp: Option<tempfile::TempDir>,
}

impl Proxy {
    pub async fn start() -> Proxy {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut p = Self::start_in(dir).await;
        p._tmp = Some(tmp);
        p
    }

    pub async fn start_in(dir: PathBuf) -> Proxy {
        Self::start_in_with(dir, &[], false).await
    }

    /// Start with extra CLI arguments. With `access_log`, stdout (JSON log at
    /// `info`) goes to `<dir>/proxy.log` so tests can inspect access entries.
    pub async fn start_with(extra: &[&str], access_log: bool) -> Proxy {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut p = Self::start_in_with(dir, extra, access_log).await;
        p._tmp = Some(tmp);
        p
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("proxy.log")).unwrap_or_default()
    }

    pub async fn start_in_with(dir: PathBuf, extra: &[&str], access_log: bool) -> Proxy {
        let token_file = dir.join("token");
        std::fs::write(&token_file, TOKEN).unwrap();
        let http: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let https: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let admin: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_rustgate-proxy"))
            .args([
                "--http-listen",
                &http.to_string(),
                "--https-listen",
                &https.to_string(),
                "--admin-listen",
                &admin.to_string(),
                "--state-dir",
                dir.join("state").to_str().unwrap(),
                "--admin-token-file",
                token_file.to_str().unwrap(),
                "--threads",
                "2",
            ])
            .args(extra)
            .env("RUST_LOG", if access_log { "warn,access=info" } else { "warn" })
            .stdout(if access_log { Stdio::from(std::fs::File::create(dir.join("proxy.log")).unwrap()) } else { Stdio::null() })
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let p = Proxy { child, http, https, admin, dir, _tmp: None };
        let admin_tls = extra.contains(&"--admin-tls-cert");
        for _ in 0..100 {
            let admin_up = if admin_tls {
                tokio::net::TcpStream::connect(p.admin).await.is_ok()
            } else {
                client().get(format!("http://{}/healthz", p.admin)).send().await.is_ok()
            };
            if admin_up && tokio::net::TcpStream::connect(p.http).await.is_ok() {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("proxy did not start");
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.http, path)
    }

    pub async fn activate(&self, snap: &GatewaySnapshot) -> reqwest::Response {
        let env = SnapshotEnvelope { digest: snap.digest(), snapshot: snap.clone() };
        self.put_envelope(&env).await
    }

    pub async fn put_envelope(&self, env: &SnapshotEnvelope) -> reqwest::Response {
        client().put(format!("http://{}/v1/snapshot", self.admin)).bearer_auth(TOKEN).json(env).send().await.unwrap()
    }

    pub async fn put_cert(&self, id: Uuid, version: i64, cert: &str, key: &str) -> reqwest::Response {
        client()
            .put(format!("http://{}/v1/certificates", self.admin))
            .bearer_auth(TOKEN)
            .json(&serde_json::json!({"id": id, "version": version, "cert_pem": cert, "key_pem": key}))
            .send()
            .await
            .unwrap()
    }

    pub async fn status(&self) -> serde_json::Value {
        client().get(format!("http://{}/v1/status", self.admin)).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap()
    }

    pub async fn get(&self, host: &str, path: &str) -> reqwest::Response {
        client().get(self.url(path)).header("host", host).send().await.unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn pool(id: u128, targets: &[String]) -> PoolSpec {
    PoolSpec {
        id: Uuid::from_u128(id),
        name: format!("pool-{id}"),
        kind: "static".into(),
        targets: targets.iter().map(|a| TargetSpec { address: a.clone() }).collect(),
        tls: false,
        tls_server_name: None,
        health: HealthSpec {
            enabled: true,
            path: "/health".into(),
            interval_ms: 200,
            timeout_ms: 500,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        },
        timeouts: Timeouts::default(),
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        swarm_service_id: None,
    }
}

pub fn route(id: u128, host: &str, prefix: &str, pool: u128) -> RouteSpec {
    RouteSpec {
        id: Uuid::from_u128(id),
        host: host.into(),
        prefix: prefix.into(),
        pool_id: Uuid::from_u128(pool),
        policy_id: None,
        certificate_id: None,
        strip_prefix: false,
        websocket: false,
        force_https: false,
    }
}

pub fn snapshot(revision: i64, routes: Vec<RouteSpec>, pools: Vec<PoolSpec>) -> GatewaySnapshot {
    GatewaySnapshot {
        gateway_id: Uuid::from_u128(1),
        revision,
        settings: GatewaySettings {
            trusted_proxies: vec![],
            approved_networks: vec!["127.0.0.0/8".parse().unwrap()],
            management_networks: vec![],
        },
        routes,
        pools,
        policies: vec![],
        certificates: vec![],
    }
}

pub async fn wait_until<F, Fut>(mut f: F, secs: u64) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < deadline {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}
