//! Route drafts (PX-01) and the simulator (PX-05).

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use rustgate_contracts::snapshot::{compile, simulate, SimulationRequest, SimulationResult, ValidationIssue};
use rustgate_domain::host::normalize_route_host;
use rustgate_domain::path::normalize_prefix;
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::{created_with_etag, with_etag};
use crate::audit::Audit;
use crate::auth::{authorize, if_match, Principal};
use crate::error::{ApiError, ApiResult, FieldError};
use crate::services::compile::{build_candidate, load_gateway, GatewayRow, GATEWAY_COLUMNS};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_routes, create_route))
        .routes(routes!(get_route, patch_route))
        .routes(routes!(duplicate_route))
        .routes(routes!(simulate_route))
}

/// Deserialize a field that may be absent (None), null (Some(None)) or a value.
pub fn nullable<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(d)?))
}

#[derive(Serialize, ToSchema, sqlx::FromRow, Clone)]
pub struct Route {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub host: String,
    pub prefix: String,
    pub pool_id: Uuid,
    pub policy_id: Option<Uuid>,
    pub certificate_id: Option<Uuid>,
    pub strip_prefix: bool,
    pub websocket: bool,
    pub force_https: bool,
    pub enabled: bool,
    pub archived: bool,
    pub version: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

const ROUTE_COLUMNS: &str = "id, gateway_id, host, prefix, pool_id, policy_id, certificate_id, strip_prefix, websocket, force_https, enabled, archived_at IS NOT NULL AS archived, version, created_at, updated_at";

pub async fn default_gateway(state: &AppState) -> ApiResult<GatewayRow> {
    sqlx::query_as(&format!("SELECT {GATEWAY_COLUMNS} FROM gateways ORDER BY created_at LIMIT 1"))
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::unavailable("No gateway configured"))
}

pub async fn gateway_or_default(state: &AppState, id: Option<Uuid>) -> ApiResult<GatewayRow> {
    match id {
        Some(id) => load_gateway(&state.db, id).await?.ok_or_else(|| ApiError::not_found("gateway")),
        None => default_gateway(state).await,
    }
}

async fn load_route(state: &AppState, id: Uuid) -> ApiResult<Route> {
    sqlx::query_as(&format!("SELECT {ROUTE_COLUMNS} FROM routes WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("route"))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct ListQuery {
    pub gateway_id: Option<Uuid>,
    #[serde(default)]
    pub include_archived: bool,
}

#[utoipa::path(get, path = "/api/v1/routes", tag = "routes", params(ListQuery), responses((status = 200, body = Vec<Route>)))]
pub async fn list_routes(State(state): State<AppState>, p: Principal, Query(q): Query<ListQuery>) -> ApiResult<Json<Vec<Route>>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "routes.list", "route", None).await?;
    let rows: Vec<Route> = sqlx::query_as(&format!(
        "SELECT {ROUTE_COLUMNS} FROM routes WHERE gateway_id = $1 AND ($2 OR archived_at IS NULL) ORDER BY host, prefix"
    ))
    .bind(gw.id)
    .bind(q.include_archived)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateRoute {
    pub gateway_id: Option<Uuid>,
    pub host: String,
    pub prefix: String,
    pub pool_id: Uuid,
    pub policy_id: Option<Uuid>,
    pub certificate_id: Option<Uuid>,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub websocket: bool,
    #[serde(default)]
    pub force_https: bool,
}

fn normalize(host: &str, prefix: &str) -> ApiResult<(String, String)> {
    let mut errors = vec![];
    let h = normalize_route_host(host).map_err(|e| errors.push(FieldError { field: "host".into(), message: e.to_string() })).ok();
    let p = normalize_prefix(prefix).map_err(|e| errors.push(FieldError { field: "prefix".into(), message: e.to_string() })).ok();
    match (h, p) {
        (Some(h), Some(p)) => Ok((h, p)),
        _ => Err(ApiError::invalid_many(errors)),
    }
}

async fn check_refs(state: &AppState, gw: Uuid, pool: Uuid, policy: Option<Uuid>, cert: Option<Uuid>) -> ApiResult<()> {
    let (pool_ok, policy_ok, cert_ok): (bool, bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM pools WHERE id = $1 AND gateway_id = $4 AND archived_at IS NULL),
                ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM policies WHERE id = $2 AND gateway_id = $4 AND archived_at IS NULL)),
                ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM certificates WHERE id = $3 AND gateway_id = $4 AND archived_at IS NULL))",
    )
    .bind(pool)
    .bind(policy)
    .bind(cert)
    .bind(gw)
    .fetch_one(&state.db)
    .await?;
    let mut errors = vec![];
    if !pool_ok {
        errors.push(FieldError { field: "pool_id".into(), message: "unknown pool".into() });
    }
    if !policy_ok {
        errors.push(FieldError { field: "policy_id".into(), message: "unknown policy".into() });
    }
    if !cert_ok {
        errors.push(FieldError { field: "certificate_id".into(), message: "unknown certificate".into() });
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid_many(errors))
    }
}

fn duplicate_err(host: &str, prefix: &str) -> ApiError {
    ApiError::conflict("duplicate_route", format!("A route for {host}{prefix} already exists on this gateway"))
}

#[utoipa::path(post, path = "/api/v1/routes", tag = "routes", request_body = CreateRoute,
    responses((status = 201, body = Route), (status = 409, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn create_route(State(state): State<AppState>, p: Principal, Json(req): Json<CreateRoute>) -> ApiResult<Response> {
    let gw = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "routes.create", "route", None).await?;
    let (host, prefix) = normalize(&req.host, &req.prefix)?;
    check_refs(&state, gw.id, req.pool_id, req.policy_id, req.certificate_id).await?;
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    let r = sqlx::query(
        "INSERT INTO routes (id, gateway_id, host, prefix, pool_id, policy_id, certificate_id, strip_prefix, websocket, force_https, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(id)
    .bind(gw.id)
    .bind(&host)
    .bind(&prefix)
    .bind(req.pool_id)
    .bind(req.policy_id)
    .bind(req.certificate_id)
    .bind(req.strip_prefix)
    .bind(req.websocket)
    .bind(req.force_https)
    .bind(p.user_id)
    .execute(&mut *tx)
    .await;
    if let Err(sqlx::Error::Database(db)) = &r {
        if db.code().as_deref() == Some("23505") {
            return Err(duplicate_err(&host, &prefix));
        }
    }
    r?;
    Audit::new("routes.create", "route", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"host": host, "prefix": prefix}))
        .scope(json!({"gateway_id": gw.id}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("routes", Some(id.to_string()));
    let route = load_route(&state, id).await?;
    Ok(created_with_etag(route.version, route))
}

#[utoipa::path(get, path = "/api/v1/routes/{id}", tag = "routes", params(("id" = Uuid, Path)), responses((status = 200, body = Route)))]
pub async fn get_route(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let route = load_route(&state, id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(route.gateway_id), "routes.get", "route", Some(id.to_string()))
        .await?;
    Ok(with_etag(route.version, route))
}

#[derive(Deserialize, ToSchema, Default)]
pub struct PatchRoute {
    pub host: Option<String>,
    pub prefix: Option<String>,
    pub pool_id: Option<Uuid>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<Uuid>)]
    pub policy_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<Uuid>)]
    pub certificate_id: Option<Option<Uuid>>,
    pub strip_prefix: Option<bool>,
    pub websocket: Option<bool>,
    pub force_https: Option<bool>,
    /// Disable keeps the draft but excludes it from the next revision.
    pub enabled: Option<bool>,
    /// Archive permanently hides the draft (frees its host/prefix).
    pub archived: Option<bool>,
}

#[utoipa::path(patch, path = "/api/v1/routes/{id}", tag = "routes", request_body = PatchRoute, params(("id" = Uuid, Path)),
    responses((status = 200, body = Route), (status = 412, body = crate::error::ErrorBody), (status = 428, body = crate::error::ErrorBody)))]
pub async fn patch_route(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PatchRoute>,
) -> ApiResult<Response> {
    let current = load_route(&state, id).await?;
    authorize(
        &state,
        &p,
        Permission::SaveRouteDraft,
        ResourceScope::gateway(current.gateway_id),
        "routes.update",
        "route",
        Some(id.to_string()),
    )
    .await?;
    let expected = if_match(&headers)?;
    if current.archived && req.archived != Some(false) {
        return Err(ApiError::conflict("archived", "Archived routes cannot be edited"));
    }
    let (host, prefix) = normalize(req.host.as_deref().unwrap_or(&current.host), req.prefix.as_deref().unwrap_or(&current.prefix))?;
    let pool_id = req.pool_id.unwrap_or(current.pool_id);
    let policy_id = req.policy_id.unwrap_or(current.policy_id);
    let certificate_id = req.certificate_id.unwrap_or(current.certificate_id);
    check_refs(&state, current.gateway_id, pool_id, policy_id, certificate_id).await?;
    let archived_at = match req.archived {
        Some(true) => Some(state.clock.now()),
        Some(false) => None,
        None => {
            if current.archived {
                Some(state.clock.now())
            } else {
                None
            }
        }
    };
    let mut tx = state.db.begin().await?;
    let r = sqlx::query(
        "UPDATE routes SET host = $3, prefix = $4, pool_id = $5, policy_id = $6, certificate_id = $7, strip_prefix = $8, websocket = $9,
            force_https = $10, enabled = $11, archived_at = $12, version = version + 1, updated_at = now()
         WHERE id = $1 AND version = $2",
    )
    .bind(id)
    .bind(expected)
    .bind(&host)
    .bind(&prefix)
    .bind(pool_id)
    .bind(policy_id)
    .bind(certificate_id)
    .bind(req.strip_prefix.unwrap_or(current.strip_prefix))
    .bind(req.websocket.unwrap_or(current.websocket))
    .bind(req.force_https.unwrap_or(current.force_https))
    .bind(req.enabled.unwrap_or(current.enabled))
    .bind(archived_at)
    .execute(&mut *tx)
    .await;
    let r = match r {
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23505") => return Err(duplicate_err(&host, &prefix)),
        other => other?,
    };
    if r.rows_affected() == 0 {
        return Err(ApiError::stale());
    }
    let action = match (req.archived, req.enabled) {
        (Some(true), _) => "routes.archive",
        (_, Some(false)) => "routes.disable",
        _ => "routes.update",
    };
    Audit::new(action, "route", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"host": host, "prefix": prefix, "base_version": expected}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("routes", Some(id.to_string()));
    let route = load_route(&state, id).await?;
    Ok(with_etag(route.version, route))
}

#[derive(Deserialize, ToSchema)]
pub struct DuplicateRoute {
    pub host: String,
    pub prefix: String,
}

#[utoipa::path(post, path = "/api/v1/routes/{id}/duplicate", tag = "routes", request_body = DuplicateRoute, params(("id" = Uuid, Path)),
    responses((status = 201, body = Route)))]
pub async fn duplicate_route(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<DuplicateRoute>,
) -> ApiResult<Response> {
    let src = load_route(&state, id).await?;
    let create = CreateRoute {
        gateway_id: Some(src.gateway_id),
        host: req.host,
        prefix: req.prefix,
        pool_id: src.pool_id,
        policy_id: src.policy_id,
        certificate_id: src.certificate_id,
        strip_prefix: src.strip_prefix,
        websocket: src.websocket,
        force_https: src.force_https,
    };
    create_route(State(state), p, Json(create)).await
}

#[derive(Serialize, ToSchema)]
pub struct SimulationResponse {
    pub result: Option<SimulationResult>,
    /// Validation issues of the draft configuration; simulation needs a valid draft.
    pub issues: Vec<ValidationIssue>,
    pub source: String,
}

#[utoipa::path(post, path = "/api/v1/routes/{id}/simulate", tag = "routes", request_body = SimulationRequest, params(("id" = Uuid, Path)),
    responses((status = 200, body = SimulationResponse)))]
pub async fn simulate_route(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<SimulationRequest>,
) -> ApiResult<Json<SimulationResponse>> {
    let route = load_route(&state, id).await?;
    authorize(
        &state,
        &p,
        Permission::SimulateRoute,
        ResourceScope::gateway(route.gateway_id),
        "routes.simulate",
        "route",
        Some(id.to_string()),
    )
    .await?;
    let gw = load_gateway(&state.db, route.gateway_id).await?.ok_or_else(|| ApiError::not_found("gateway"))?;
    // Read-only: builds an in-memory candidate, no revision, no network calls, no quota.
    let (snapshot, issues) = build_candidate(&state.db, &gw, 0, state.cfg.stale_after_secs).await?;
    let compiled = match compile(&snapshot) {
        Ok(c) => c,
        Err(more) => {
            let mut all = issues;
            all.extend(more);
            return Ok(Json(SimulationResponse { result: None, issues: all, source: "draft".into() }));
        }
    };
    Ok(Json(SimulationResponse { result: Some(simulate(&compiled, &req)), issues, source: "draft".into() }))
}
