#![allow(dead_code)]
//! Integration harness: real PostgreSQL (disposable database), the controller app
//! in-process on ephemeral ports, a real proxy process and local fixture backends.
//! Tests print SKIPPED and return when RUSTGATE_TEST_DATABASE_URL is not set.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use rustgate_controller::config::Config;
use rustgate_controller::state::AppState;
use serde_json::{json, Value};

pub const PROXY_TOKEN: &str = "controller-test-proxy-token-0123456789abcdef";
pub const ADMIN_PASSWORD: &str = "correct horse battery staple";

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn http() -> reqwest::Client {
    rustgate_pqtls::install_default();
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(15)).build().unwrap()
}

// ------------------------------------------------------------------ fixture backends

#[derive(Clone)]
pub struct Backend {
    pub addr: SocketAddr,
    pub healthy: Arc<AtomicBool>,
    pub hits: Arc<AtomicU64>,
}

#[derive(Clone)]
struct BState {
    name: String,
    healthy: Arc<AtomicBool>,
    hits: Arc<AtomicU64>,
}

async fn echo(State(s): State<BState>, headers: HeaderMap, uri: axum::http::Uri) -> impl IntoResponse {
    s.hits.fetch_add(1, Ordering::SeqCst);
    Json(json!({"backend": s.name, "uri": uri.to_string(), "host": headers.get("host").and_then(|v| v.to_str().ok())}))
}

async fn health(State(s): State<BState>) -> impl IntoResponse {
    if s.healthy.load(Ordering::SeqCst) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

pub async fn backend(name: &str) -> Backend {
    let healthy = Arc::new(AtomicBool::new(true));
    let hits = Arc::new(AtomicU64::new(0));
    let st = BState { name: name.into(), healthy: healthy.clone(), hits: hits.clone() };
    let app = Router::new().route("/health", get(health)).fallback(echo).with_state(st);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, app).await.unwrap();
    });
    Backend { addr, healthy, hits }
}

// ------------------------------------------------------------------ proxy process

pub struct Proxy {
    child: Child,
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub admin: SocketAddr,
    /// CA that signed the admin listener certificate (TLS 1.3, X25519MLKEM768 only).
    pub admin_ca: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn proxy_binary() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/rustgate-proxy");
    assert!(p.exists(), "build the proxy first: cargo build -p rustgate-proxy (expected {})", p.display());
    p
}

/// Admin listener PKI like `scripts/gen-admin-tls.sh`: a throwaway CA signs a
/// certificate for 127.0.0.1/localhost; the CA key is not kept.
fn admin_tls(dir: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca.distinguished_name.push(rcgen::DnType::CommonName, "RustGate proxy admin test CA");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca_cert, &ca_key)
        .unwrap();
    let (ca_p, cert_p, key_p) = (dir.join("admin-ca.pem"), dir.join("admin-tls.pem"), dir.join("admin-tls.key"));
    std::fs::write(&ca_p, ca_cert.pem()).unwrap();
    std::fs::write(&cert_p, leaf.pem()).unwrap();
    std::fs::write(&key_p, key.serialize_pem()).unwrap();
    (ca_p, cert_p, key_p)
}

pub async fn start_proxy(dir: &std::path::Path) -> Proxy {
    let token = dir.join("proxy-token");
    std::fs::write(&token, PROXY_TOKEN).unwrap();
    let (admin_ca, admin_cert, admin_key) = admin_tls(dir);
    let http_addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let https: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let admin: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let child = Command::new(proxy_binary())
        .args([
            "--http-listen",
            &http_addr.to_string(),
            "--https-listen",
            &https.to_string(),
            "--admin-listen",
            &admin.to_string(),
            "--state-dir",
            dir.join("proxy-state").to_str().unwrap(),
            "--admin-token-file",
            token.to_str().unwrap(),
            "--admin-tls-cert",
            admin_cert.to_str().unwrap(),
            "--admin-tls-key",
            admin_key.to_str().unwrap(),
            "--threads",
            "2",
        ])
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let p = Proxy { child, http: http_addr, https, admin, admin_ca };
    for _ in 0..100 {
        if p.admin_client().get(format!("{}/healthz", p.admin_url())).send().await.is_ok() {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("proxy did not start");
}

impl Proxy {
    /// Admin API base URL (TLS; the certificate carries an IP SAN for 127.0.0.1).
    pub fn admin_url(&self) -> String {
        format!("https://{}", self.admin)
    }

    /// Client for the admin API with the same PQ-only TLS policy as the controller.
    pub fn admin_client(&self) -> reqwest::Client {
        let ca = std::fs::read_to_string(&self.admin_ca).unwrap();
        reqwest::Client::builder()
            .no_proxy()
            .use_preconfigured_tls(rustgate_pqtls::client_config(rustgate_pqtls::KxPolicy::PqOnly, &ca, None).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    /// Send a request through the proxy with the given Host header.
    pub async fn get(&self, host: &str, path: &str) -> (u16, Value) {
        let r = http().get(format!("http://{}{}", self.http, path)).header("host", host).send().await.unwrap();
        let s = r.status().as_u16();
        let v = r.json::<Value>().await.unwrap_or(Value::Null);
        (s, v)
    }
}

// ------------------------------------------------------------------ controller

pub struct Env {
    /// Self-signed certificate/key for `localhost`, trusted by the controller's webhook client.
    pub webhook_cert: (String, String),
    pub state: AppState,
    pub base: String,
    pub agent_addr: SocketAddr,
    pub proxy: Proxy,
    pub db_name: String,
    _tmp: tempfile::TempDir,
}

pub async fn start(profile: &str) -> Option<Env> {
    start_with(profile, &[]).await
}

/// Like `start`, with extra controller flags (for example the ACME directory).
pub async fn start_with(profile: &str, extra: &[String]) -> Option<Env> {
    rustgate_pqtls::install_default();
    let (_pool, url) = rustgate_storage::testing::fresh_db().await?;
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("master.key");
    std::fs::write(&key, hex::encode(rand::random::<[u8; 32]>())).unwrap();
    let proxy = start_proxy(tmp.path()).await;
    let webhook_cert = self_signed(&["localhost"]);
    let webhook_ca = tmp.path().join("webhook-ca.pem");
    std::fs::write(&webhook_ca, &webhook_cert.0).unwrap();
    let console_port = free_port();
    let agent_port = free_port();
    let mut args: Vec<String> = [
        "rustgate-controller",
        "--database-url",
        &url,
        "--listen",
        &format!("127.0.0.1:{console_port}"),
        "--agent-listen",
        &format!("127.0.0.1:{agent_port}"),
        "--master-key-file",
        key.to_str().unwrap(),
        "--proxy-admin-url",
        &proxy.admin_url(),
        "--proxy-admin-ca-file",
        proxy.admin_ca.to_str().unwrap(),
        "--proxy-admin-token-file",
        tmp.path().join("proxy-token").to_str().unwrap(),
        "--profile",
        profile,
        "--cookie-secure",
        "false",
        "--proxy-poll-secs",
        "1",
        "--webhook-allowlist",
        "localhost",
        "--webhook-ca-file",
        webhook_ca.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().cloned());
    let cfg = Config::parse_from(args);
    let state = rustgate_controller::build_state(cfg, Arc::new(rustgate_controller::clock::SystemClock)).await.unwrap();
    rustgate_controller::spawn_background(&state);
    let l = tokio::net::TcpListener::bind(("127.0.0.1", console_port)).await.unwrap();
    let app = rustgate_controller::console_app(state.clone());
    tokio::spawn(async move {
        axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let al = tokio::net::TcpListener::bind(("127.0.0.1", agent_port)).await.unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        rustgate_controller::agent_api::serve(st, al).await.unwrap();
    });
    let db_name = url.rsplit('/').next().unwrap().to_string();
    Some(Env {
        webhook_cert,
        state,
        base: format!("http://127.0.0.1:{console_port}"),
        agent_addr: format!("127.0.0.1:{agent_port}").parse().unwrap(),
        proxy,
        db_name,
        _tmp: tmp,
    })
}

/// A logged-in browser-like API client (session cookie + CSRF header).
#[derive(Clone)]
pub struct Api {
    pub base: String,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub user_id: Option<String>,
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub body: Value,
    pub headers: reqwest::header::HeaderMap,
}

impl Resp {
    pub fn etag(&self) -> String {
        self.headers.get("etag").unwrap().to_str().unwrap().to_string()
    }
    pub fn id(&self) -> String {
        self.body["id"].as_str().unwrap_or_else(|| panic!("no id in {}", self.body)).to_string()
    }
    #[track_caller]
    pub fn ok(self, expected: u16) -> Self {
        assert_eq!(self.status, expected, "unexpected status, body: {}", self.body);
        self
    }
}

impl Api {
    pub fn anonymous(env: &Env) -> Api {
        Api::anonymous_at(&env.base)
    }

    pub fn anonymous_at(base: &str) -> Api {
        Api { base: base.to_string(), cookie: None, csrf: None, user_id: None }
    }

    pub async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>, extra: &[(&str, &str)]) -> Resp {
        let mut r = http().request(method.clone(), format!("{}{}", self.base, path));
        if let Some(c) = &self.cookie {
            r = r.header("cookie", c);
        }
        if method != reqwest::Method::GET {
            if let Some(c) = &self.csrf {
                r = r.header("x-csrf-token", c);
            }
        }
        for (k, v) in extra {
            r = r.header(*k, *v);
        }
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        Resp { status, body, headers }
    }

    pub async fn get(&self, path: &str) -> Resp {
        self.send(reqwest::Method::GET, path, None, &[]).await
    }
    pub async fn post(&self, path: &str, body: Value) -> Resp {
        self.send(reqwest::Method::POST, path, Some(body), &[]).await
    }
    pub async fn patch(&self, path: &str, body: Value, etag: &str) -> Resp {
        self.send(reqwest::Method::PATCH, path, Some(body), &[("if-match", etag)]).await
    }

    pub async fn login(env: &Env, username: &str, password: &str) -> Result<Api, Resp> {
        Api::login_at(&env.base, username, password).await
    }

    pub async fn login_at(base: &str, username: &str, password: &str) -> Result<Api, Resp> {
        let anon = Api::anonymous_at(base);
        let r = anon.post("/api/v1/session", json!({"username": username, "password": password})).await;
        if r.status != 200 && r.status != 201 {
            return Err(r);
        }
        let cookies: Vec<String> = r
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap().to_string())
            .collect();
        let mut api = Api { base: base.to_string(), cookie: Some(cookies.join("; ")), csrf: None, user_id: None };
        let me = api.get("/api/v1/session").await.ok(200);
        api.csrf = me.body["csrf_token"].as_str().map(String::from);
        api.user_id = me.body["user_id"].as_str().map(String::from);
        Ok(api)
    }

    /// First-administrator bootstrap (loopback only) followed by login.
    pub async fn bootstrap(env: &Env) -> Api {
        Api::bootstrap_at(&env.base).await
    }

    pub async fn bootstrap_at(base: &str) -> Api {
        Api::anonymous_at(base)
            .post("/api/v1/bootstrap", json!({"username": "admin", "display_name": "Admin", "password": ADMIN_PASSWORD}))
            .await
            .ok(201);
        Api::login_at(base, "admin", ADMIN_PASSWORD).await.unwrap()
    }

    pub async fn create_user(&self, env: &Env, username: &str, role: &str) -> Api {
        self.post(
            "/api/v1/users",
            json!({"username": username, "display_name": username, "password": ADMIN_PASSWORD,
                   "grants": [{"role": role, "scope_type": "global"}]}),
        )
        .await
        .ok(201);
        Api::login(env, username, ADMIN_PASSWORD).await.unwrap()
    }

    /// Wait for a job to leave queued/running.
    pub async fn wait_job(&self, job_id: &str) -> Value {
        for _ in 0..300 {
            let j = self.get(&format!("/api/v1/jobs/{job_id}")).await.ok(200).body;
            if !matches!(j["status"].as_str(), Some("queued") | Some("running")) {
                return j;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("job {job_id} did not finish");
    }

    /// Propose and (if needed by environment) execute a change; returns the finished job.
    pub async fn execute(&self, change_id: &str) -> Value {
        let key = uuid::Uuid::new_v4().to_string();
        let r = self
            .send(reqwest::Method::POST, &format!("/api/v1/changes/{change_id}/execute"), None, &[("idempotency-key", &key)])
            .await
            .ok(202);
        self.wait_job(r.body["job_id"].as_str().unwrap()).await
    }

    /// Approve the change's loopback fixture network for static upstreams.
    pub async fn allow_loopback_upstreams(&self) -> String {
        let gws = self.get("/api/v1/gateways").await.ok(200);
        let gw = gws.body[0]["id"].as_str().unwrap().to_string();
        let g = self.get(&format!("/api/v1/gateways/{gw}")).await.ok(200);
        self.patch(&format!("/api/v1/gateways/{gw}"), json!({"approved_networks": ["127.0.0.0/8"]}), &g.etag()).await.ok(200);
        gw
    }

    /// Build a revision from current drafts and publish it; returns (revision body, job).
    pub async fn publish_current(&self) -> (Value, Value) {
        let gw = self.get("/api/v1/gateways").await.ok(200).body[0].clone();
        let active = gw["active_revision"].as_i64().unwrap();
        let rev = self.post("/api/v1/revisions", json!({"expected_active_revision": active})).await.ok(201).body;
        let ch = self.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev["id"]})).await.ok(201);
        let job = self.execute(&ch.id()).await;
        (rev, job)
    }
}

/// Poll until `f` returns Some or the timeout elapses.
pub async fn eventually<T, F, Fut>(secs: u64, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(tokio::time::Instant::now() < deadline, "condition not met within {secs}s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Self-signed certificate (PEM cert, PEM key) for the given hosts.
pub fn self_signed(hosts: &[&str]) -> (String, String) {
    let ck = rcgen::generate_simple_self_signed(hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>()).unwrap();
    (ck.cert.pem(), ck.key_pair.serialize_pem())
}

impl Api {
    pub async fn upload_certificate(&self, name: &str, cert: &str, key: &str, hosts: &str, certificate_id: Option<&str>) -> Resp {
        let mut form = reqwest::multipart::Form::new()
            .text("name", name.to_string())
            .text("certificate", cert.to_string())
            .text("private_key", key.to_string())
            .text("hosts", hosts.to_string());
        if let Some(c) = certificate_id {
            form = form.text("certificate_id", c.to_string());
        }
        let resp = http()
            .post(format!("{}/api/v1/certificates", self.base))
            .header("cookie", self.cookie.clone().unwrap())
            .header("x-csrf-token", self.csrf.clone().unwrap())
            .multipart(form)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.json().await.unwrap_or(Value::Null);
        Resp { status, body, headers }
    }
}
