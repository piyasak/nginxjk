//! Mutual-TLS listener for agents and collectors (SW-01, SOC-01).
//!
//! The TLS layer verifies client certificates against the controller-internal CA when
//! presented; only `/agent/v1/enroll` accepts connections without one (single-use token).
//! Every other endpoint requires a verified certificate whose fingerprint maps to a
//! non-revoked identity, so revocation takes effect immediately.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use rustgate_contracts::agent::{CommandEnvelope, CommandResult, EnrollRequest, EnrollResponse, Inventory, SyncResponse};
use rustgate_contracts::events::{EventBatch, IngestResult};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use uuid::Uuid;

use crate::audit::Audit;
use crate::crypto::token_hash;
use crate::error::{ApiError, ApiResult};
use crate::services::inventory;
use crate::services::pki::fingerprint_der;
use crate::services::soc::{ingest, IngestContext};
use crate::state::AppState;

/// Fingerprint of the verified client certificate, if one was presented.
#[derive(Clone, Debug)]
pub struct PeerCert(pub Option<String>);

#[derive(Clone, Debug)]
pub struct Identity {
    pub id: Uuid,
    pub cluster_id: Uuid,
    pub kind: String,
    pub name: String,
}

async fn identity(state: &AppState, peer: &PeerCert, kinds: &[&str]) -> ApiResult<Identity> {
    let fp = peer.0.as_ref().ok_or_else(ApiError::unauthorized)?;
    let row: Option<(Uuid, Uuid, String, String)> =
        sqlx::query_as("SELECT id, cluster_id, kind, name FROM agents WHERE certificate_fingerprint = $1 AND revoked_at IS NULL")
            .bind(fp)
            .fetch_optional(&state.db)
            .await?;
    let (id, cluster_id, kind, name) = row.ok_or_else(ApiError::unauthorized)?;
    if !kinds.contains(&kind.as_str()) {
        return Err(ApiError::forbidden());
    }
    sqlx::query("UPDATE agents SET last_seen_at = $2 WHERE id = $1").bind(id).bind(state.clock.now()).execute(&state.db).await?;
    Ok(Identity { id, cluster_id, kind, name })
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/agent/v1/enroll", post(enroll))
        .route("/agent/v1/inventory", post(push_inventory))
        .route("/agent/v1/commands", get(poll_commands))
        .route("/agent/v1/commands/{id}/result", post(command_result))
        .route("/agent/v1/events", post(push_events))
        .route("/agent/v1/heartbeat", post(heartbeat))
        .route("/agent/v1/healthz", get(|| async { "ok" }))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state)
}

async fn enroll(State(state): State<AppState>, Json(req): Json<EnrollRequest>) -> ApiResult<Json<EnrollResponse>> {
    if !matches!(req.kind.as_str(), "agent" | "collector") {
        return Err(ApiError::invalid("kind", "agent or collector"));
    }
    let name: String = req.name.chars().filter(|c| c.is_ascii_alphanumeric() || "-._".contains(*c)).take(64).collect();
    if name.is_empty() {
        return Err(ApiError::invalid("name", "required"));
    }
    let now = state.clock.now();
    let mut tx = state.db.begin().await?;
    // Single use: the token is consumed atomically, expired or reused tokens fail.
    let claimed: Option<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE enrollment_tokens SET used_at = $3 WHERE token_hash = $1 AND kind = $2 AND used_at IS NULL AND expires_at > $3 RETURNING id, cluster_id",
    )
    .bind(token_hash(&req.token))
    .bind(&req.kind)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((token_id, cluster_id)) = claimed else {
        drop(tx);
        Audit::new("agents.enroll", "enrollment_token", "denied")
            .details(json!({"kind": req.kind, "name": name, "reason": "invalid, expired or used token"}))
            .write(&state.db)
            .await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "enrollment_denied", "Enrollment token is invalid, expired or already used"));
    };
    let id = Uuid::new_v4();
    let (cert_pem, fingerprint) = state
        .pki
        .sign_client_csr(&req.csr_pem, &format!("{}:{id}", req.kind))
        .map_err(|_| ApiError::invalid("csr_pem", "not a valid certificate signing request"))?;
    sqlx::query("INSERT INTO agents (id, cluster_id, kind, name, certificate_fingerprint, certificate_pem, last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(id)
        .bind(cluster_id)
        .bind(&req.kind)
        .bind(&name)
        .bind(&fingerprint)
        .bind(&cert_pem)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    Audit::new("agents.enroll", "agent", "succeeded")
        .resource(id)
        .details(json!({"cluster_id": cluster_id, "kind": req.kind, "name": name, "token_id": token_id, "fingerprint": fingerprint}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(EnrollResponse { identity_id: id, cluster_id, certificate_pem: cert_pem, ca_pem: state.pki.ca_pem.clone() }))
}

async fn push_inventory(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCert>,
    Json(inv): Json<Inventory>,
) -> ApiResult<Json<SyncResponse>> {
    let who = identity(&state, &peer, &["agent"]).await?;
    if inv.nodes.len() > 5000 || inv.services.len() > 10000 || inv.tasks.len() > 100000 {
        return Err(ApiError::invalid("inventory", "inventory exceeds supported size"));
    }
    inventory::apply(&state, who.cluster_id, who.id, inv).await?;
    Ok(Json(SyncResponse { accepted: true, next_sync_secs: 10 }))
}

async fn poll_commands(State(state): State<AppState>, Extension(peer): Extension<PeerCert>) -> ApiResult<Json<Vec<CommandEnvelope>>> {
    let who = identity(&state, &peer, &["agent"]).await?;
    let rows: Vec<(Uuid, serde_json::Value, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "UPDATE agent_commands SET status = 'delivered', delivered_at = $2
         WHERE id IN (SELECT id FROM agent_commands WHERE cluster_id = $1 AND status = 'pending' ORDER BY created_at LIMIT 10 FOR UPDATE SKIP LOCKED)
         RETURNING id, command, created_at",
    )
    .bind(who.cluster_id)
    .bind(state.clock.now())
    .fetch_all(&state.db)
    .await?;
    let mut out = vec![];
    for (id, cmd, at) in rows {
        match serde_json::from_value(cmd) {
            Ok(command) => out.push(CommandEnvelope { command_id: id, command, issued_at: at }),
            Err(_) => {
                sqlx::query("UPDATE agent_commands SET status = 'failed', result = $2 WHERE id = $1")
                    .bind(id)
                    .bind(json!({"message": "undecodable command"}))
                    .execute(&state.db)
                    .await?;
            }
        }
    }
    Ok(Json(out))
}

async fn command_result(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCert>,
    Path(id): Path<Uuid>,
    Json(res): Json<CommandResult>,
) -> ApiResult<StatusCode> {
    let who = identity(&state, &peer, &["agent"]).await?;
    if !matches!(res.status.as_str(), "succeeded" | "failed" | "rejected") {
        return Err(ApiError::invalid("status", "succeeded, failed or rejected"));
    }
    let message: String = rustgate_domain::redact::redact_text(&res.message).chars().take(2000).collect();
    let r = sqlx::query(
        "UPDATE agent_commands SET status = $3, result = $4, completed_at = $5 WHERE id = $1 AND cluster_id = $2 AND status IN ('delivered','pending')",
    )
    .bind(id)
    .bind(who.cluster_id)
    .bind(&res.status)
    .bind(json!({"status": res.status, "message": message, "agent_id": who.id}))
    .bind(state.clock.now())
    .execute(&state.db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::conflict("command_not_pending", "Command is unknown, belongs to another cluster or already completed"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn push_events(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCert>,
    Json(batch): Json<EventBatch>,
) -> ApiResult<Json<IngestResult>> {
    let who = identity(&state, &peer, &["agent", "collector"]).await?;
    if batch.events.len() > rustgate_contracts::events::MAX_BATCH {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "batch_too_large", "At most 1000 events per batch"));
    }
    record_source(&state, &who, batch.dropped_since_last as i64, batch.spool_bytes as i64).await?;
    let ctx = IngestContext { demo: false, forced_cluster: Some(who.cluster_id), agent_id: Some(who.id) };
    Ok(Json(ingest(&state, batch.events, ctx).await?))
}

#[derive(Deserialize)]
struct Heartbeat {
    #[serde(default)]
    dropped_since_last: u64,
    #[serde(default)]
    spool_bytes: u64,
    node: Option<String>,
}

async fn record_source(state: &AppState, who: &Identity, dropped: i64, spool: i64) -> ApiResult<()> {
    let source_id = format!("{}:{}", who.kind, who.id);
    sqlx::query(
        "INSERT INTO event_sources (source_id, cluster_id, agent_id, node, kind, last_seen_at, dropped_total, spool_bytes, gap_open)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,false)
         ON CONFLICT (source_id) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at, dropped_total = event_sources.dropped_total + EXCLUDED.dropped_total,
           spool_bytes = EXCLUDED.spool_bytes, gap_open = false",
    )
    .bind(&source_id)
    .bind(who.cluster_id)
    .bind(who.id)
    .bind(&who.name)
    .bind(&who.kind)
    .bind(state.clock.now())
    .bind(dropped)
    .bind(spool)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn heartbeat(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCert>,
    Json(hb): Json<Heartbeat>,
) -> ApiResult<StatusCode> {
    let mut who = identity(&state, &peer, &["agent", "collector"]).await?;
    if let Some(n) = hb.node {
        who.name = n.chars().filter(|c| c.is_ascii_alphanumeric() || "-._".contains(*c)).take(64).collect();
    }
    record_source(&state, &who, hb.dropped_since_last as i64, hb.spool_bytes as i64).await?;
    if hb.dropped_since_last > 0 {
        let mut e = crate::services::soc::internal_event(
            "collector",
            &format!("controller:telemetry:{}", who.id),
            format!("dropped:{}:{}", who.id, state.clock.now().timestamp_millis()),
            "telemetry.dropped",
            "medium",
            json!({"dropped": hb.dropped_since_last, "spool_bytes": hb.spool_bytes, "identity": who.id}),
        );
        e.cluster_id = Some(who.cluster_id);
        crate::services::soc::emit(&state, e).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Build the rustls server config: controller CA verifies client certs when presented.
pub fn tls_config(state: &AppState) -> anyhow::Result<rustls::ServerConfig> {
    let (cert_pem, key_pem) = state.pki.issue_server_cert(&state.cfg.agent_server_names)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_bytes())?.ok_or_else(|| anyhow::anyhow!("no key"))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut state.pki.ca_pem.as_bytes()) {
        roots.add(c?)?;
    }
    // rustls 0.23.48+ marks the ring provider deprecated because it lacks post-quantum
    // key exchange. ring avoids the aws-lc C/cmake toolchain; see docs/decisions.md D-008.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).allow_unauthenticated().build()?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

pub async fn serve(state: AppState, listener: TcpListener) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(&state)?));
    let app = router(state);
    loop {
        let (tcp, addr): (_, SocketAddr) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "agent listener accept failed");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    tracing::debug!(%addr, error = %e, "agent TLS handshake failed");
                    return;
                }
                Err(_) => return,
            };
            let fp = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| fingerprint_der(c.as_ref()));
            let svc = app.layer(Extension(PeerCert(fp)));
            let svc = TowerToHyperService::new(svc.map_request(|r: hyper::Request<hyper::body::Incoming>| r.map(axum::body::Body::new)));
            if let Err(e) =
                hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), svc).await
            {
                tracing::debug!(%addr, error = %e, "agent connection ended with error");
            }
        });
    }
}
