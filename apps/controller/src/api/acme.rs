//! Automatic HTTPS settings and certificate orders (WS-02). See `services::acme`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::routes::gateway_or_default;
use crate::audit::Audit;
use crate::auth::{authorize, authorize_global, Principal};
use crate::error::{ApiError, ApiResult};
use crate::services::acme;
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_acme, put_acme)).routes(routes!(list_orders, create_order)).routes(routes!(get_order))
}

#[derive(Serialize, ToSchema)]
pub struct AcmeAccountView {
    pub contact_email: Option<String>,
    pub agreed_at: chrono::DateTime<chrono::Utc>,
    /// False when the account was made for another CA than the one configured now.
    pub matches_directory: bool,
}

#[derive(Serialize, ToSchema)]
pub struct AcmeStatus {
    /// `RUSTGATE_ACME_DIRECTORY` is set.
    pub enabled: bool,
    pub directory_url: Option<String>,
    /// For example "Let's Encrypt".
    pub directory_label: Option<String>,
    /// Test CA: certificates are not trusted by browsers.
    pub staging: bool,
    pub account: Option<AcmeAccountView>,
    /// Terms of service and account are in place: orders can be placed.
    pub ready: bool,
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct GatewayQuery {
    pub gateway_id: Option<Uuid>,
}

#[utoipa::path(get, path = "/api/v1/acme", tag = "acme", params(GatewayQuery), responses((status = 200, body = AcmeStatus)))]
pub async fn get_acme(State(state): State<AppState>, p: Principal, Query(q): Query<GatewayQuery>) -> ApiResult<Json<AcmeStatus>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "acme.get", "acme", None).await?;
    let dir = acme::directory(&state.cfg).map_err(|_| ApiError::internal())?;
    let account = acme::account_row(&state).await?.map(|(url, email, _, at)| AcmeAccountView {
        contact_email: email,
        agreed_at: at,
        matches_directory: dir.as_ref().is_some_and(|d| d.url == url),
    });
    let ready = account.as_ref().is_some_and(|a| a.matches_directory);
    Ok(Json(AcmeStatus {
        enabled: dir.is_some(),
        directory_url: dir.as_ref().map(|d| d.url.clone()),
        directory_label: dir.as_ref().map(|d| d.label.clone()),
        staging: dir.as_ref().is_some_and(|d| d.staging),
        account,
        ready,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct AcmeTerms {
    /// Optional address the CA may use for expiry and policy notices.
    pub contact_email: Option<String>,
    /// Must be true: the administrator accepts the CA's terms of service.
    pub agree_terms: bool,
}

fn valid_email(e: &str) -> bool {
    let e = e.trim();
    e.len() <= 254
        && e.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.'))
        && !e.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | '<' | '>' | '"' | '\\'))
}

#[utoipa::path(put, path = "/api/v1/acme", tag = "acme", request_body = AcmeTerms,
    responses((status = 200, body = AcmeStatus), (status = 409, body = crate::error::ErrorBody), (status = 503, body = crate::error::ErrorBody)))]
pub async fn put_acme(State(state): State<AppState>, p: Principal, Json(req): Json<AcmeTerms>) -> ApiResult<Json<AcmeStatus>> {
    authorize_global(&state, &p, Permission::ManageSystem, "acme.terms", "acme").await?;
    if !req.agree_terms {
        return Err(ApiError::invalid("agree_terms", "accept the certificate authority's terms to continue"));
    }
    let email = req.contact_email.as_deref().map(str::trim).filter(|e| !e.is_empty());
    if let Some(e) = email {
        if !valid_email(e) {
            return Err(ApiError::invalid("contact_email", "enter a valid e-mail address"));
        }
    }
    let result = acme::register(&state, email, p.user_id).await;
    Audit::new("acme.terms", "acme", if result.is_ok() { "succeeded" } else { "failed" })
        .actor(p.user_id, &p.username)
        .details(json!({"directory": acme::directory(&state.cfg).ok().flatten().map(|d| d.url), "contact": email.is_some()}))
        .write(&state.db)
        .await?;
    result?;
    state.publish("acme", None);
    get_acme(State(state), p, Query(GatewayQuery { gateway_id: None })).await
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct AcmeOrder {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub hosts: Vec<String>,
    /// `issue` or `renew`.
    pub purpose: String,
    pub certificate_id: Option<Uuid>,
    /// `pending`, `valid` or `failed`.
    pub status: String,
    /// `queued`, `ordering`, `validating`, `issuing`, `storing`, `done`.
    pub step: String,
    /// `acme_unreachable`, `acme_rate_limited`, `acme_name_rejected`, `acme_gateway_unavailable`, `acme_failed`.
    pub error_code: Option<String>,
    /// The CA's explanation (untrusted text, shown as data).
    pub error: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

const ORDER_COLUMNS: &str = "id, gateway_id, hosts, purpose, certificate_id, status, step, error_code, error, created_at, updated_at";

#[derive(Deserialize, ToSchema)]
pub struct CreateOrder {
    pub gateway_id: Option<Uuid>,
    /// Domain names the certificate must cover (DNS must point at the gateway, port 80 open).
    pub hosts: Vec<String>,
}

#[utoipa::path(post, path = "/api/v1/acme/orders", tag = "acme", request_body = CreateOrder,
    responses((status = 202, body = AcmeOrder), (status = 409, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn create_order(State(state): State<AppState>, p: Principal, Json(req): Json<CreateOrder>) -> ApiResult<Response> {
    let gw = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::ManageCertificates, ResourceScope::gateway(gw.id), "acme.order", "certificate", None).await?;
    let hosts = acme::order_hosts(&req.hosts).map_err(|m| ApiError::invalid("hosts", m))?;
    let dir = acme::directory(&state.cfg).map_err(|_| ApiError::internal())?.ok_or_else(acme::disabled)?;
    match acme::account_row(&state).await? {
        Some((url, ..)) if url == dir.url => {}
        _ => return Err(ApiError::conflict("acme_terms_required", "An administrator must accept the certificate authority's terms first")),
    }
    let id = acme::start_order(&state, gw.id, hosts, None, Some(p.user_id)).await?;
    let order = load_order(&state, id).await?;
    Ok((StatusCode::ACCEPTED, Json(order)).into_response())
}

async fn load_order(state: &AppState, id: Uuid) -> ApiResult<AcmeOrder> {
    sqlx::query_as(&format!("SELECT {ORDER_COLUMNS} FROM acme_orders WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("order"))
}

#[utoipa::path(get, path = "/api/v1/acme/orders", tag = "acme", params(GatewayQuery), responses((status = 200, body = Vec<AcmeOrder>)))]
pub async fn list_orders(State(state): State<AppState>, p: Principal, Query(q): Query<GatewayQuery>) -> ApiResult<Json<Vec<AcmeOrder>>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "acme.orders", "certificate", None).await?;
    let rows = sqlx::query_as(&format!("SELECT {ORDER_COLUMNS} FROM acme_orders WHERE gateway_id = $1 ORDER BY created_at DESC LIMIT 20"))
        .bind(gw.id)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(rows))
}

#[utoipa::path(get, path = "/api/v1/acme/orders/{id}", tag = "acme", params(("id" = Uuid, Path)), responses((status = 200, body = AcmeOrder)))]
pub async fn get_order(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<AcmeOrder>> {
    let order = load_order(&state, id).await?;
    authorize(
        &state,
        &p,
        Permission::ViewRoutes,
        ResourceScope::gateway(order.gateway_id),
        "acme.order.get",
        "certificate",
        Some(id.to_string()),
    )
    .await?;
    Ok(Json(order))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ws02_contact_email_is_checked() {
        assert!(super::valid_email("ops@example.com"));
        assert!(!super::valid_email("ops@example.com, other@x.y"));
        assert!(!super::valid_email("no-at-sign"));
        assert!(!super::valid_email("a@b"));
    }
}
