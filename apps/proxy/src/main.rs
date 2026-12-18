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
    let state = Arc::new(ProxyState::new(ProxyConfig {
        state_dir: args.state_dir.clone(),
        admin_token: token,
        upstream_ca_pem,
    }));
    state.load_from_disk();

    let conf = ServerConf {
        threads: args.threads,
        grace_period_seconds: Some(5),
        graceful_shutdown_timeout_seconds: Some(10),
        ..Default::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let mut proxy = pingora::proxy::http_proxy_service(
        &server.configuration,
        Gateway {
            state: state.clone(),
            upstream_ca,
        },
    );
    proxy.add_tcp(&args.http_listen);
    if let Some(https) = &args.https_listen {
        let mut tls = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(SniResolver { state: state.clone() }))?;
        tls.enable_h2();
        proxy.add_tls_with_settings(https, None, tls);
    }
    server.add_service(proxy);
    server.add_service(background_service(
        "rustgate-admin",
        Background {
            state,
            admin_listen: args.admin_listen,
        },
    ));
    tracing::info!(http = %args.http_listen, https = ?args.https_listen, "rustgate proxy starting");
    server.run_forever();
}
