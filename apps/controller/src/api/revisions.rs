//! Immutable candidate revisions with validation and redacted diff (PX-06).

use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::Json;
use rustgate_contracts::snapshot::{GatewaySnapshot, ValidationIssue};
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::created;
use crate::api::routes::gateway_or_default;
use crate::audit::Audit;
use crate::auth::{authorize, Principal};
use crate::error::{ApiError, ApiResult};
use crate::services::compile::{build_candidate, diff, GatewayRow, GATEWAY_COLUMNS};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_revisions, create_revision)).routes(routes!(get_revision))
}

#[derive(Serialize, ToSchema, sqlx::FromRow, Clone)]
pub struct Revision {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub number: i64,
    pub base_revision: i64,
    pub digest: String,
    pub content_digest: String,
    pub status: String,
    #[schema(value_type = Vec<ValidationIssue>)]
    pub issues: Value,
    #[schema(value_type = Vec<Object>)]
    pub redacted_diff: Value,
    pub source: String,
    pub rollback_of: Option<Uuid>,
    pub created_by: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub published_at: Option<chrono::DateTime<chrono::Utc>>,
    #[sqlx(skip)]
    pub active: bool,
}

#[derive(Serialize, ToSchema)]
pub struct RevisionDetail {
    #[serde(flatten)]
    pub revision: Revision,
    pub snapshot: GatewaySnapshot,
}

pub const REVISION_COLUMNS: &str =
    "id, gateway_id, number, base_revision, digest, content_digest, status, issues, redacted_diff, source, rollback_of, created_by, created_at, published_at";

pub async fn active_snapshot<'e, E: sqlx::PgExecutor<'e>>(db: E, gw: &GatewayRow) -> ApiResult<Option<GatewaySnapshot>> {
    if gw.active_revision == 0 {
        return Ok(None);
    }
    let row: Option<(Value,)> = sqlx::query_as("SELECT snapshot FROM revisions WHERE gateway_id = $1 AND number = $2")
        .bind(gw.id)
        .bind(gw.active_revision)
        .fetch_optional(db)
        .await?;
    Ok(row.and_then(|(v,)| serde_json::from_value(v).ok()))
}

/// Persist a frozen candidate. The caller holds the gateway row lock in `tx`.
pub async fn insert_revision(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    gw: &GatewayRow,
    snapshot: &GatewaySnapshot,
    issues: &[ValidationIssue],
    source: &str,
    rollback_of: Option<Uuid>,
    actor: Uuid,
) -> ApiResult<Uuid> {
    let active = active_snapshot(&mut **tx, gw).await?;
    let d = diff(active.as_ref(), snapshot);
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO revisions (id, gateway_id, number, base_revision, snapshot, digest, content_digest, status, issues, redacted_diff, source, rollback_of, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(id)
    .bind(gw.id)
    .bind(snapshot.revision)
    .bind(gw.active_revision)
    .bind(serde_json::to_value(snapshot).unwrap())
    .bind(snapshot.digest())
    .bind(snapshot.content_digest())
    .bind(if issues.is_empty() { "valid" } else { "invalid" })
    .bind(json!(issues))
    .bind(json!(d))
    .bind(source)
    .bind(rollback_of)
    .bind(actor)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

pub async fn next_number(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, gateway: Uuid) -> ApiResult<(GatewayRow, i64)> {
    let gw: GatewayRow = sqlx::query_as(&format!("SELECT {GATEWAY_COLUMNS} FROM gateways WHERE id = $1 FOR UPDATE"))
        .bind(gateway)
        .fetch_one(&mut **tx)
        .await?;
    let (n,): (i64,) = sqlx::query_as("SELECT COALESCE(MAX(number), 0) + 1 FROM revisions WHERE gateway_id = $1")
        .bind(gateway)
        .fetch_one(&mut **tx)
        .await?;
    Ok((gw, n))
}

pub async fn load_revision(state: &AppState, id: Uuid) -> ApiResult<Revision> {
    let mut r: Revision = sqlx::query_as(&format!("SELECT {REVISION_COLUMNS} FROM revisions WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("revision"))?;
    let (active,): (i64,) =
        sqlx::query_as("SELECT active_revision FROM gateways WHERE id = $1").bind(r.gateway_id).fetch_one(&state.db).await?;
    r.active = active == r.number;
    Ok(r)
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct RevQuery {
    pub gateway_id: Option<Uuid>,
}

#[utoipa::path(get, path = "/api/v1/revisions", tag = "revisions", params(RevQuery), responses((status = 200, body = Vec<Revision>)))]
pub async fn list_revisions(State(state): State<AppState>, p: Principal, Query(q): Query<RevQuery>) -> ApiResult<Json<Vec<Revision>>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "revisions.list", "revision", None).await?;
    let mut rows: Vec<Revision> =
        sqlx::query_as(&format!("SELECT {REVISION_COLUMNS} FROM revisions WHERE gateway_id = $1 ORDER BY number DESC LIMIT 200"))
            .bind(gw.id)
            .fetch_all(&state.db)
            .await?;
    for r in &mut rows {
        r.active = r.number == gw.active_revision;
    }
    Ok(Json(rows))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateRevision {
    pub gateway_id: Option<Uuid>,
    /// The revision the author expects to be active; 409 if it changed.
    pub expected_active_revision: i64,
}

#[utoipa::path(post, path = "/api/v1/revisions", tag = "revisions", request_body = CreateRevision,
    responses((status = 201, body = Revision), (status = 409, body = crate::error::ErrorBody)))]
pub async fn create_revision(State(state): State<AppState>, p: Principal, Json(req): Json<CreateRevision>) -> ApiResult<Response> {
    let gw0 = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw0.id), "revisions.create", "revision", None).await?;
    let mut tx = state.db.begin().await?;
    let (gw, number) = next_number(&mut tx, gw0.id).await?;
    if gw.active_revision != req.expected_active_revision {
        return Err(ApiError::conflict(
            "active_revision_changed",
            format!("Revision {} is active, not {}", gw.active_revision, req.expected_active_revision),
        ));
    }
    let (snapshot, issues) = build_candidate(&state.db, &gw, number, state.cfg.stale_after_secs).await?;
    let id = insert_revision(&mut tx, &gw, &snapshot, &issues, "candidate", None, p.user_id).await?;
    Audit::new("revisions.create", "revision", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .digest(snapshot.digest())
        .details(json!({"number": number, "valid": issues.is_empty(), "issues": issues.len()}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("revisions", Some(id.to_string()));
    Ok(created(load_revision(&state, id).await?))
}

#[utoipa::path(get, path = "/api/v1/revisions/{id}", tag = "revisions", params(("id" = Uuid, Path)), responses((status = 200, body = RevisionDetail)))]
pub async fn get_revision(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<RevisionDetail>> {
    let revision = load_revision(&state, id).await?;
    authorize(
        &state,
        &p,
        Permission::ViewRoutes,
        ResourceScope::gateway(revision.gateway_id),
        "revisions.get",
        "revision",
        Some(id.to_string()),
    )
    .await?;
    let (snap,): (Value,) = sqlx::query_as("SELECT snapshot FROM revisions WHERE id = $1").bind(id).fetch_one(&state.db).await?;
    Ok(Json(RevisionDetail { revision, snapshot: serde_json::from_value(snap).map_err(|_| ApiError::internal())? }))
}
