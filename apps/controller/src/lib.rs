//! RustGate controller: REST API, change control, inventory, SOC pipeline and the
//! agent mTLS listener.

pub mod agent_api;
pub mod api;
pub mod audit;
pub mod auth;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod error;
pub mod services;
pub mod state;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, Notify};
use tower_http::services::{ServeDir, ServeFile};

use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::crypto::{DbSecretStore, SecretStore};
use crate::services::gateway_client::HttpGatewayClient;
use crate::services::notifier::WebhookNotifier;
use crate::services::pki::Pki;
use crate::state::AppState;

/// The generated OpenAPI document (no database needed).
pub fn openapi() -> utoipa::openapi::OpenApi {
    api::openapi()
}

pub fn read_token_file(path: &std::path::Path) -> anyhow::Result<String> {
    let t = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?.trim().to_string();
    anyhow::ensure!(t.len() >= 32, "proxy admin token in {} must be at least 32 characters", path.display());
    Ok(t)
}

/// Connect, migrate, seed the default gateway and build shared state.
pub async fn build_state(cfg: Config, clock: Arc<dyn Clock>) -> anyhow::Result<AppState> {
    let db = rustgate_storage::connect(&cfg.database_url, 20).await.context("connecting to PostgreSQL")?;
    rustgate_storage::migrate(&db).await.context("running migrations")?;
    let key = DbSecretStore::load_key(&cfg.master_key_file)?;
    let secrets: Arc<dyn SecretStore> = Arc::new(DbSecretStore::new(db.clone(), key));
    let token = read_token_file(&cfg.proxy_admin_token_file)?;
    match services::acme::directory(&cfg)? {
        Some(d) => tracing::info!(directory = %d.url, staging = d.staging, "automatic HTTPS: ACME enabled"),
        None => tracing::info!("automatic HTTPS: off (RUSTGATE_ACME_DIRECTORY not set)"),
    }
    let admin_ca = match &cfg.proxy_admin_ca_file {
        Some(p) => Some(std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?),
        None => None,
    };
    match services::gateway_client::admin_link(&cfg.proxy_admin_url, admin_ca.is_some(), cfg.allow_plaintext_proxy_admin)? {
        services::gateway_client::AdminLink::PqTls => {
            tracing::info!(url = %cfg.proxy_admin_url, "proxy admin link: TLS 1.3, X25519MLKEM768 only")
        }
        services::gateway_client::AdminLink::PlainLoopback => {
            tracing::info!(url = %cfg.proxy_admin_url, "proxy admin link: plain HTTP on loopback")
        }
        services::gateway_client::AdminLink::PlainAllowed => {
            tracing::warn!(url = %cfg.proxy_admin_url, "proxy admin link: plain HTTP to another host (RUSTGATE_ALLOW_PLAINTEXT_PROXY_ADMIN)")
        }
    }
    // Seed or update the default gateway endpoint from configuration.
    sqlx::query(
        "INSERT INTO gateways (id, name, environment, proxy_admin_url) VALUES ($1, $2, 'development', $3)
         ON CONFLICT (name) DO UPDATE SET proxy_admin_url = EXCLUDED.proxy_admin_url",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(&cfg.gateway_name)
    .bind(&cfg.proxy_admin_url)
    .execute(&db)
    .await?;
    let pki = Arc::new(Pki::load_or_create(&db, &secrets).await?);
    let extra_ca = match &cfg.webhook_ca_file {
        Some(p) => Some(std::fs::read_to_string(p)?),
        None => None,
    };
    let notifier = Arc::new(WebhookNotifier::new(extra_ca.as_deref())?);
    let (tx, _) = broadcast::channel(256);
    Ok(AppState {
        db,
        cfg: Arc::new(cfg),
        clock,
        secrets,
        gateway_client: Arc::new(HttpGatewayClient::new(token, admin_ca.as_deref())?),
        notifier,
        pki,
        rules: Arc::new(rustgate_rules::RuleConfig::default()),
        stream: tx,
        job_wakeup: Arc::new(Notify::new()),
    })
}

/// Console router: REST API plus built frontend assets.
pub fn console_app(state: AppState) -> Router {
    let static_dir = state.cfg.static_dir.clone();
    let db = state.db.clone();
    let (api, _) = api::router(state);
    // Liveness answers while the process serves; readiness also requires the database.
    let mut app = api.route("/healthz", axum::routing::get(|| async { "ok" })).route(
        "/readyz",
        axum::routing::get(move || {
            let db = db.clone();
            async move {
                match sqlx::query("SELECT 1").execute(&db).await {
                    Ok(_) => (axum::http::StatusCode::OK, "ready"),
                    Err(_) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
                }
            }
        }),
    );
    if let Some(dir) = static_dir {
        let index = dir.join("index.html");
        app = app.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
    }
    app.layer(axum::middleware::from_fn(api::security_headers)).layer(axum::middleware::from_fn(api::request_id))
}

/// Start background workers (jobs, proxy poller, SOC workers).
pub fn spawn_background(state: &AppState) {
    tokio::spawn(services::jobs::run_worker(state.clone()));
    tokio::spawn(services::poller::run(state.clone()));
    services::workers::spawn_all(state);
}

pub async fn run(cfg: Config) -> anyhow::Result<()> {
    if cfg.demo() {
        tracing::warn!("DEMO PROFILE: simulated inputs are enabled and labelled; do not use for production");
    }
    let console_addr: SocketAddr = cfg.listen.parse().context("RUSTGATE_LISTEN")?;
    let agent_addr: SocketAddr = cfg.agent_listen.parse().context("RUSTGATE_AGENT_LISTEN")?;
    let state = build_state(cfg, Arc::new(SystemClock)).await?;
    spawn_background(&state);
    let agent_listener = TcpListener::bind(agent_addr).await.with_context(|| format!("binding {agent_addr}"))?;
    let agent_state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = agent_api::serve(agent_state, agent_listener).await {
            tracing::error!(error = %e, "agent listener stopped");
        }
    });
    let listener = TcpListener::bind(console_addr).await.with_context(|| format!("binding {console_addr}"))?;
    tracing::info!(%console_addr, %agent_addr, "controller listening");
    axum::serve(listener, console_app(state).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
