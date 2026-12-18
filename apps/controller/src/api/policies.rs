//! Source CIDR and rate-limit policies (PX-04).

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use ipnet::IpNet;
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::routes::{gateway_or_default, ListQuery};
use crate::api::{created_with_etag, with_etag};
use crate::audit::Audit;
use crate::auth::{authorize, if_match, Principal};
use crate::error::{ApiError, ApiResult, FieldError};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_policies, create_policy)).routes(routes!(get_policy, patch_policy))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Policy {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub name: String,
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub rate_per_sec: Option<i32>,
    pub burst: Option<i32>,
    pub archived: bool,
    pub version: i64,
}

const COLS: &str = "id, gateway_id, name, allow_cidrs, deny_cidrs, rate_per_sec, burst, archived_at IS NOT NULL AS archived, version";

async fn load(state: &AppState, id: Uuid) -> ApiResult<Policy> {
    sqlx::query_as(&format!("SELECT {COLS} FROM policies WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("policy"))
}

#[derive(Deserialize, ToSchema)]
pub struct PolicyInput {
    pub gateway_id: Option<Uuid>,
    pub name: Option<String>,
    pub allow_cidrs: Option<Vec<String>>,
    pub deny_cidrs: Option<Vec<String>>,
    pub rate_per_sec: Option<i32>,
    pub burst: Option<i32>,
    pub archived: Option<bool>,
}

pub(crate) fn validate(
    name: &str,
    allow: &[String],
    deny: &[String],
    rate: Option<i32>,
    burst: Option<i32>,
) -> ApiResult<(Vec<String>, Vec<String>)> {
    let mut errors = vec![];
    if name.trim().is_empty() {
        errors.push(FieldError { field: "name".into(), message: "required".into() });
    }
    let norm = |field: &str, v: &[String], errors: &mut Vec<FieldError>| -> Vec<String> {
        v.iter()
            .filter_map(|c| match c.trim().parse::<IpNet>() {
                Ok(n) => Some(n.trunc().to_string()),
                Err(_) => {
                    errors.push(FieldError { field: field.into(), message: format!("'{c}' is not a CIDR") });
                    None
                }
            })
            .collect()
    };
    let a = norm("allow_cidrs", allow, &mut errors);
    let d = norm("deny_cidrs", deny, &mut errors);
    match (rate, burst) {
        (Some(r), Some(b)) if r > 0 && b > 0 && r <= 100_000 && b <= 100_000 => {}
        (None, None) => {}
        _ => errors.push(FieldError { field: "rate_per_sec".into(), message: "rate and burst must both be set (1-100000)".into() }),
    }
    if errors.is_empty() {
        Ok((a, d))
    } else {
        Err(ApiError::invalid_many(errors))
    }
}

#[utoipa::path(get, path = "/api/v1/policies", tag = "policies", params(ListQuery), responses((status = 200, body = Vec<Policy>)))]
pub async fn list_policies(State(state): State<AppState>, p: Principal, Query(q): Query<ListQuery>) -> ApiResult<Json<Vec<Policy>>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "policies.list", "policy", None).await?;
    Ok(Json(
        sqlx::query_as(&format!("SELECT {COLS} FROM policies WHERE gateway_id = $1 AND ($2 OR archived_at IS NULL) ORDER BY name"))
            .bind(gw.id)
            .bind(q.include_archived)
            .fetch_all(&state.db)
            .await?,
    ))
}

#[utoipa::path(post, path = "/api/v1/policies", tag = "policies", request_body = PolicyInput, responses((status = 201, body = Policy)))]
pub async fn create_policy(State(state): State<AppState>, p: Principal, Json(req): Json<PolicyInput>) -> ApiResult<Response> {
    let gw = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "policies.create", "policy", None).await?;
    let name = req.name.clone().unwrap_or_default();
    let (allow, deny) =
        validate(&name, req.allow_cidrs.as_deref().unwrap_or(&[]), req.deny_cidrs.as_deref().unwrap_or(&[]), req.rate_per_sec, req.burst)?;
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO policies (id, gateway_id, name, allow_cidrs, deny_cidrs, rate_per_sec, burst) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(id)
        .bind(gw.id)
        .bind(name.trim())
        .bind(&allow)
        .bind(&deny)
        .bind(req.rate_per_sec)
        .bind(req.burst)
        .execute(&mut *tx)
        .await?;
    Audit::new("policies.create", "policy", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"name": name, "allow": allow, "deny": deny, "rate": req.rate_per_sec, "burst": req.burst}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    let pol = load(&state, id).await?;
    Ok(created_with_etag(pol.version, pol))
}

#[utoipa::path(get, path = "/api/v1/policies/{id}", tag = "policies", params(("id" = Uuid, Path)), responses((status = 200, body = Policy)))]
pub async fn get_policy(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let pol = load(&state, id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(pol.gateway_id), "policies.get", "policy", Some(id.to_string()))
        .await?;
    Ok(with_etag(pol.version, pol))
}

#[utoipa::path(patch, path = "/api/v1/policies/{id}", tag = "policies", request_body = PolicyInput, params(("id" = Uuid, Path)), responses((status = 200, body = Policy)))]
pub async fn patch_policy(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PolicyInput>,
) -> ApiResult<Response> {
    let cur = load(&state, id).await?;
    authorize(
        &state,
        &p,
        Permission::SaveRouteDraft,
        ResourceScope::gateway(cur.gateway_id),
        "policies.update",
        "policy",
        Some(id.to_string()),
    )
    .await?;
    let expected = if_match(&headers)?;
    let name = req.name.clone().unwrap_or(cur.name.clone());
    let (rate, burst) =
        if req.rate_per_sec.is_some() || req.burst.is_some() { (req.rate_per_sec, req.burst) } else { (cur.rate_per_sec, cur.burst) };
    let (allow, deny) = validate(
        &name,
        req.allow_cidrs.as_deref().unwrap_or(&cur.allow_cidrs),
        req.deny_cidrs.as_deref().unwrap_or(&cur.deny_cidrs),
        rate,
        burst,
    )?;
    let mut tx = state.db.begin().await?;
    let r = sqlx::query(
        "UPDATE policies SET name = $3, allow_cidrs = $4, deny_cidrs = $5, rate_per_sec = $6, burst = $7,
           archived_at = CASE WHEN $8::bool IS NULL THEN archived_at WHEN $8 THEN now() ELSE NULL END,
           version = version + 1, updated_at = now() WHERE id = $1 AND version = $2",
    )
    .bind(id)
    .bind(expected)
    .bind(&name)
    .bind(&allow)
    .bind(&deny)
    .bind(rate)
    .bind(burst)
    .bind(req.archived)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::stale());
    }
    Audit::new("policies.update", "policy", "succeeded").actor(p.user_id, &p.username).resource(id).write(&mut *tx).await?;
    tx.commit().await?;
    let pol = load(&state, id).await?;
    Ok(with_etag(pol.version, pol))
}
