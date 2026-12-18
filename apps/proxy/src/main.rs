//! RustGate proxy process.

use std::sync::Arc;

use async_trait::async_trait;
use clap::Parser;
use pingora::server::configuration::ServerConf;
use pingora::server::{Server, ShutdownWatch};
use pingora::services::background::{background_service, BackgroundService};
use rustgate_proxy::state::{ProxyConfig, ProxyState};
use rustgate_proxy::{admin, gateway::Gateway, health, tls::SniResolver};

#[derive(Parser, Debug)]
#[command(name = "rustgate-proxy", about = "RustGate Pingora reverse proxy")]
struct Args {
    /// Public HTTP listener.
    #[arg(long, env = "RUSTGATE_PROXY_HTTP", default_value = "0.0.0.0:8080")]
    http_listen: String,
    /// Public HTTPS listener (SNI certificates from the active snapshot).
    #[arg(long, env = "RUSTGATE_PROXY_HTTPS")]
    https_listen: Option<String>,
    /// Private admin listener. Bind to a private network only.
    #[arg(long, env = "RUSTGATE_PROXY_ADMIN", default_value = "127.0.0.1:9180")]
    admin_listen: String,
    /// Directory for the last verified snapshot and staged certificates.
    #[arg(long, env = "RUSTGATE_PROXY_STATE_DIR", default_value = "./.data/proxy")]
    state_dir: std::path::PathBuf,
    /// File containing the admin bearer token shared with the controller.
    #[arg(long, env = "RUSTGATE_PROXY_ADMIN_TOKEN_FILE")]
    admin_token_file: std::path::PathBuf,
    /// Extra CA bundle trusted for upstream TLS (e.g. a private CA).
    #[arg(long, env = "RUSTGATE_PROXY_UPSTREAM_CA")]
    upstream_ca: Option<std::path::PathBuf>,
    /// Worker threads for the proxy service.
    #[arg(long, env = "RUSTGATE_PROXY_THREADS", default_value_t = 4)]
    threads: usize,
}

struct Background {
    state: Arc<ProxyState>,
    admin_listen: String,
}

#[async_trait]
impl BackgroundService for Background {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let hc = tokio::spawn(health::run(self.state.clone()));
        let listener = match tokio::net::TcpListener::bind(&self.admin_listen).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, addr = %self.admin_listen, "admin listener bind failed");
                std::process::exit(2);
            }
        };
        tracing::info!(addr = %self.admin_listen, "admin listener ready");
        let app = admin::router(self.state.clone());
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        });
        if let Err(e) = server.await {
            tracing::error!(error = %e, "admin server failed");
        }
        hc.abort();
    }
}

fn main() -> anyhow::Result<()> {
    // `rustgate-proxy healthcheck [admin-addr]` exits 0 when the admin /healthz answers 200.
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("healthcheck") {
        let addr = argv.get(2).map(String::as_str).unwrap_or("127.0.0.1:9180");
        std::process::exit(if probe(addr, "/healthz") { 0 } else { 1 });
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,pingora=warn".into()))
        .json()
        .init();
    let args = Args::parse();
    let token = std::fs::read_to_string(&args.admin_token_file)?.trim().to_string();
    anyhow::ensure!(token.len() >= 32, "admin token must be at least 32 characters");
    let upstream_ca_pem = match &args.upstream_ca {
        Some(p) => Some(std::fs::read_to_string(p)?),
        None => None,
    };
    let upstream_ca = match &upstream_ca_pem {
        Some(pem) => {
            let certs = pingora::tls::x509::X509::stack_from_pem(pem.as_bytes())?;
            Some(Arc::new(certs.into_boxed_slice()))
        }
        None => None,
    };
    std::fs::create_dir_all(&args.state_dir)?;
    let state = Arc::new(ProxyState::new(ProxyConfig { state_dir: args.state_dir.clone(), admin_token: token, upstream_ca_pem }));
    state.load_from_disk();

    let conf = ServerConf {
        threads: args.threads,
        grace_period_seconds: Some(5),
        graceful_shutdown_timeout_seconds: Some(10),
        ..Default::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let mut proxy = pingora::proxy::http_proxy_service(&server.configuration, Gateway { state: state.clone(), upstream_ca });
    proxy.add_tcp(&args.http_listen);
    if let Some(https) = &args.https_listen {
        let mut tls = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(SniResolver { state: state.clone() }))?;
        tls.enable_h2();
        proxy.add_tls_with_settings(https, None, tls);
    }
    server.add_service(proxy);
    server.add_service(background_service("rustgate-admin", Background { state, admin_listen: args.admin_listen }));
    tracing::info!(http = %args.http_listen, https = ?args.https_listen, "rustgate proxy starting");
    server.run_forever();
}

/// Container health probe without extra tools: plain HTTP/1.0 GET, success on status 200.
fn probe(addr: &str, path: &str) -> bool {
    use std::io::{Read, Write};
    let Ok(sock) = addr.parse::<std::net::SocketAddr>() else { return false };
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&sock, std::time::Duration::from_secs(2)) else { return false };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    if s.write_all(format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).unwrap_or(0);
    std::str::from_utf8(&buf[..n]).map(|l| l.starts_with("HTTP/1.") && l.get(8..13) == Some(" 200 ")).unwrap_or(false)
}
