//! Private admin listener used by the controller: stage certificates, activate
//! snapshots and report observed state. Requires a bearer token; must only be bound on
//! the private admin network. With a certificate configured it serves TLS 1.3 with
//! the X25519MLKEM768 hybrid only (D-020): the controller is the only client.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use rustgate_contracts::proxy::{CertificateMaterial, ProxyError};
use rustgate_contracts::snapshot::SnapshotEnvelope;
use sha2::{Digest, Sha256};

use crate::state::ProxyState;

fn authorized(state: &ProxyState, headers: &HeaderMap) -> bool {
    let Some(v) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(token) = v.strip_prefix("Bearer ") else { return false };
    // constant-time comparison of digests
    let a = Sha256::digest(token.as_bytes());
    let b = Sha256::digest(state.config.admin_token.as_bytes());
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(ProxyError { code: "unauthorized".into(), message: "admin token required".into(), issues: vec![] }))
        .into_response()
}

pub fn router(state: Arc<ProxyState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/v1/status", get(status))
        .route("/v1/snapshot", put(put_snapshot))
        .route("/v1/certificates", put(put_certificate))
        .route("/v1/acme-challenges/{token}", put(put_challenge).delete(delete_challenge))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .with_state(state)
}

async fn readyz(State(st): State<Arc<ProxyState>>) -> Response {
    if st.active.load().is_some() {
        (StatusCode::OK, "ready").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
    }
}

async fn status(State(st): State<Arc<ProxyState>>, headers: HeaderMap) -> Response {
    if !authorized(&st, &headers) {
        return unauthorized();
    }
    Json(st.status()).into_response()
}

async fn metrics(State(st): State<Arc<ProxyState>>, headers: HeaderMap) -> Response {
    if !authorized(&st, &headers) {
        return unauthorized();
    }
    st.metrics.prometheus().into_response()
}

async fn put_snapshot(State(st): State<Arc<ProxyState>>, headers: HeaderMap, Json(env): Json<SnapshotEnvelope>) -> Response {
    if !authorized(&st, &headers) {
        return unauthorized();
    }
    let st2 = st.clone();
    match tokio::task::spawn_blocking(move || st2.activate(&env, true)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => (StatusCode::UNPROCESSABLE_ENTITY, Json(e)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn put_certificate(State(st): State<Arc<ProxyState>>, headers: HeaderMap, Json(m): Json<CertificateMaterial>) -> Response {
    if !authorized(&st, &headers) {
        return unauthorized();
    }
    match st.install_cert(&m, true) {
        Ok(fp) => (StatusCode::OK, Json(serde_json::json!({"id": m.id, "version": m.version, "fingerprint_sha256": fp}))).into_response(),
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, Json(e)).into_response(),
    }
}

#[derive(serde::Deserialize)]
struct ChallengeBody {
    key_authorization: String,
    #[serde(default = "default_ttl")]
    ttl_secs: u64,
}

fn default_ttl() -> u64 {
    600
}

async fn put_challenge(
    State(st): State<Arc<ProxyState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Json(b): Json<ChallengeBody>,
) -> Response {
    if !authorized(&st, &headers) {
        return unauthorized();
    }
    match st.put_acme_challenge(&token, &b.key_authorization, std::time::Duration::from_secs(b.ttl_secs)) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, Json(e)).into_response(),
    }
}

async fn delete_challenge(State(st): State<Arc<ProxyState>>, Path(token): Path<String>, headers: HeaderMap) -> Response {
    if !authorized(&st, &headers) {
        return unauthorized();
    }
    st.acme.remove(&token);
    StatusCode::NO_CONTENT.into_response()
}

/// Serve the admin router over TLS until `shutdown` resolves. Each handshake runs in its
/// own task with a timeout, so a slow or non-PQ peer cannot stall other connections.
pub async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: Router,
    tls: rustls::ServerConfig,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::service::TowerToHyperService;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    tokio::pin!(shutdown);
    loop {
        let (tcp, addr) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "admin accept failed");
                    continue;
                }
            },
            _ = &mut shutdown => return,
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    // includes peers that offer no ML-KEM-768 group
                    tracing::info!(%addr, error = %e, "admin TLS handshake refused");
                    return;
                }
                Err(_) => return,
            };
            let group = rustgate_pqtls::group_name(tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
            tracing::debug!(%addr, kx_group = %group, "admin TLS session");
            let svc = TowerToHyperService::new(app);
            if let Err(e) =
                hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), svc).await
            {
                tracing::debug!(%addr, error = %e, "admin connection ended with error");
            }
        });
    }
}
