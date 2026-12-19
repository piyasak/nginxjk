//! REST API under /api/v1. OpenAPI is generated from these handlers.

pub mod acme;
pub mod certificates;
pub mod changes;
pub mod imports;
pub mod overview;
pub mod policies;
pub mod pools;
pub mod revisions;
pub mod routes;
pub mod session;
pub mod sites;
pub mod soc;
pub mod stream;
pub mod swarm;
pub mod users;

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;

use crate::error::REQUEST_ID;
use crate::state::AppState;

#[derive(OpenApi)]
#[openapi(
    info(title = "RustGate API", version = "1.0.0", description = "RustGate controller REST API. All writes need a session cookie plus X-CSRF-Token."),
    tags(
        (name = "session"), (name = "users"), (name = "routes"), (name = "pools"), (name = "policies"),
        (name = "certificates"), (name = "revisions"), (name = "changes"), (name = "swarm"), (name = "soc"),
        (name = "overview"), (name = "imports"), (name = "sites"), (name = "acme")
    )
)]
pub struct ApiDoc;

fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(session::router())
        .merge(users::router())
        .merge(routes::router())
        .merge(pools::router())
        .merge(policies::router())
        .merge(imports::router())
        .merge(sites::router())
        .merge(certificates::router())
        .merge(acme::router())
        .merge(revisions::router())
        .merge(changes::router())
        .merge(swarm::router())
        .merge(soc::router())
        .merge(overview::router())
        .merge(stream::router())
}

pub fn openapi() -> utoipa::openapi::OpenApi {
    api_router().split_for_parts().1
}

pub fn router(state: AppState) -> (axum::Router, utoipa::openapi::OpenApi) {
    let (api, doc) = api_router().split_for_parts();
    let api = api.layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)).with_state(state);
    (api, doc)
}

/// Assign a request id, expose it to error bodies and response headers.
pub async fn request_id(req: Request, next: Next) -> Response {
    let id = uuid::Uuid::new_v4().to_string();
    let mut resp = REQUEST_ID.scope(id.clone(), next.run(req)).await;
    resp.headers_mut().insert(HeaderName::from_static("x-request-id"), HeaderValue::from_str(&id).expect("uuid header"));
    resp
}

/// Conservative security headers for the console.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        ),
    );
    resp
}

pub fn created<T: Serialize>(v: T) -> Response {
    (StatusCode::CREATED, Json(v)).into_response()
}

pub fn with_etag<T: Serialize>(version: i64, v: T) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut().insert("etag", HeaderValue::from_str(&format!("\"{version}\"")).expect("etag"));
    r
}

pub fn created_with_etag<T: Serialize>(version: i64, v: T) -> Response {
    let mut r = (StatusCode::CREATED, Json(v)).into_response();
    r.headers_mut().insert("etag", HeaderValue::from_str(&format!("\"{version}\"")).expect("etag"));
    r
}

/// Opaque cursor: base64("<rfc3339>|<id>").
pub fn encode_cursor(t: chrono::DateTime<chrono::Utc>, id: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{}|{id}", t.to_rfc3339()))
}

pub fn decode_cursor(c: &str) -> Option<(chrono::DateTime<chrono::Utc>, String)> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(c).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (t, id) = s.split_once('|')?;
    Some((t.parse().ok()?, id.to_string()))
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct Page<T: Serialize> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}
