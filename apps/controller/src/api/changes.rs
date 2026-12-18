//! Change control: propose, approve (independent second person), execute (PX-06,
//! SW-03/04/06, section 2). Jobs and audit trail.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rustgate_contracts::snapshot::GatewaySnapshot;
use rustgate_domain::approval::{
    approval_expiry, change_digest, check_approve, check_execute, requires_approval, ApprovalError, ApprovalFacts, ChangeFacts, ChangeKind,
    Environment,
};
use rustgate_domain::roles::{Permission, ResourceScope};
use rustgate_domain::swarm::{validate_scale, ServiceMode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::revisions::{insert_revision, next_number};
use crate::api::{decode_cursor, encode_cursor, Page};
use crate::audit::Audit;
use crate::auth::{authorize, Principal};
use crate::error::{ApiError, ApiResult};
use crate::services::compile::load_gateway;
use crate::services::{idempotency, inventory};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_changes, propose_change))
        .routes(routes!(get_change))
        .routes(routes!(approve_change))
        .routes(routes!(execute_change))
        .routes(routes!(get_job))
        .routes(routes!(list_audit))
}

#[derive(Serialize, ToSchema, sqlx::FromRow, Clone)]
pub struct Change {
    pub id: Uuid,
    pub kind: String,
    pub resource_type: String,
    pub resource_id: String,
    pub gateway_id: Option<Uuid>,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub environment: String,
    #[schema(value_type = Object)]
    pub payload: Value,
    pub base_version: i64,
    pub digest: String,
    pub summary: String,
    pub requires_approval: bool,
    pub requested_by: Uuid,
    pub requested_by_name: String,
    pub status: String,
    pub job_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub version: i64,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct ApprovalView {
    pub id: Uuid,
    pub approver: Uuid,
    pub approver_name: String,
    pub digest: String,
    pub base_version: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Job {
    pub id: Uuid,
    pub change_id: Option<Uuid>,
    pub kind: String,
    pub status: String,
    #[schema(value_type = Object)]
    pub progress: Value,
    pub error: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize, ToSchema)]
pub struct ChangeDetail {
    #[serde(flatten)]
    pub change: Change,
    pub approvals: Vec<ApprovalView>,
    pub job: Option<Job>,
    /// Whether the current user may approve (independent, eligible, not requester).
    pub can_approve: bool,
}

const CHANGE_SELECT: &str = "SELECT c.id, c.kind, c.resource_type, c.resource_id, c.gateway_id, c.cluster_id, c.service_id, c.environment, c.payload,
    c.base_version, c.digest, c.summary, c.requires_approval, c.requested_by, u.username AS requested_by_name, c.status, c.job_id, c.created_at, c.version
    FROM changes c JOIN users u ON u.id = c.requested_by";

async fn load_change(state: &AppState, id: Uuid) -> ApiResult<Change> {
    sqlx::query_as(&format!("{CHANGE_SELECT} WHERE c.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("change"))
}

fn scope_of(c: &Change) -> ResourceScope {
    ResourceScope { cluster_id: c.cluster_id, gateway_id: c.gateway_id, service_id: c.service_id }
}

fn kind_permission(kind: ChangeKind) -> Permission {
    match kind {
        ChangeKind::Publish | ChangeKind::Rollback => Permission::ProposePublish,
        ChangeKind::Scale => Permission::ScaleService,
        ChangeKind::Drain | ChangeKind::NodeActivate => Permission::RequestDrain,
        ChangeKind::ServiceUpdate | ChangeKind::ServiceRollback => Permission::UpdateService,
        ChangeKind::Activate => Permission::ManageSystem,
    }
}

/// Accounts eligible to propose or approve production changes.
pub async fn eligible_approvers(db: &PgPool) -> sqlx::Result<i64> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT u.id) FROM users u JOIN role_grants g ON g.user_id = u.id
         WHERE u.disabled_at IS NULL AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now())
           AND g.role IN ('operator','administrator')",
    )
    .fetch_one(db)
    .await?;
    Ok(n)
}

#[derive(Deserialize, ToSchema, Serialize, Clone)]
pub struct ProposeChange {
    /// publish, rollback, scale, drain, node_activate, activate, service_update, service_rollback
    pub kind: String,
    pub revision_id: Option<Uuid>,
    pub target_revision_id: Option<Uuid>,
    pub gateway_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub replicas: Option<i64>,
    pub expected_version: Option<i64>,
    pub image: Option<String>,
}

struct Prepared {
    kind: ChangeKind,
    resource_type: &'static str,
    resource_id: String,
    gateway_id: Option<Uuid>,
    cluster_id: Option<Uuid>,
    service_id: Option<Uuid>,
    environment: Environment,
    base_version: i64,
    payload: Value,
    summary: String,
}

fn env_of(s: &str) -> Environment {
    Environment::parse(s).unwrap_or(Environment::Production)
}

async fn swarm_guard(state: &AppState, cluster_id: Uuid) -> ApiResult<()> {
    let (fresh, _) = inventory::freshness(state, cluster_id).await?;
    if !fresh {
        return Err(ApiError::conflict("inventory_stale", "Cluster inventory is stale; writes are disabled until the agent reconnects"));
    }
    let q = inventory::quorum(state, cluster_id).await?;
    if !q.mutation_allowed {
        return Err(ApiError::conflict("quorum_blocked", q.message.clone()).with_details(json!(q)));
    }
    Ok(())
}

async fn prepare(state: &AppState, p: &Principal, req: &ProposeChange) -> ApiResult<Prepared> {
    let kind = ChangeKind::parse(&req.kind).ok_or_else(|| ApiError::invalid("kind", "unknown change kind"))?;
    match kind {
        ChangeKind::Publish => {
            let rid = req.revision_id.ok_or_else(|| ApiError::invalid("revision_id", "required"))?;
            let (gw_id, number, base, status, digest): (Uuid, i64, i64, String, String) =
                sqlx::query_as("SELECT gateway_id, number, base_revision, status, digest FROM revisions WHERE id = $1")
                    .bind(rid)
                    .fetch_optional(&state.db)
                    .await?
                    .ok_or_else(|| ApiError::not_found("revision"))?;
            let gw = load_gateway(&state.db, gw_id).await?.ok_or_else(|| ApiError::not_found("gateway"))?;
            if status != "valid" {
                return Err(ApiError::conflict("revision_not_valid", format!("Revision {number} is {status} and cannot be published")));
            }
            if base != gw.active_revision {
                return Err(ApiError::conflict(
                    "revision_outdated",
                    format!("Revision {number} was built on {base}; revision {} is active", gw.active_revision),
                ));
            }
            Ok(Prepared {
                kind,
                resource_type: "gateway",
                resource_id: gw.id.to_string(),
                gateway_id: Some(gw.id),
                cluster_id: gw.cluster_id,
                service_id: None,
                environment: env_of(&gw.environment),
                base_version: gw.active_revision,
                payload: json!({"revision_id": rid, "revision_number": number, "digest": digest}),
                summary: format!("Publish revision {number} to gateway {}", gw.name),
            })
        }
        ChangeKind::Rollback => {
            let target = req.target_revision_id.ok_or_else(|| ApiError::invalid("target_revision_id", "required"))?;
            let (gw_id, tnum, published_at, snap): (Uuid, i64, Option<chrono::DateTime<chrono::Utc>>, Value) =
                sqlx::query_as("SELECT gateway_id, number, published_at, snapshot FROM revisions WHERE id = $1")
                    .bind(target)
                    .fetch_optional(&state.db)
                    .await?
                    .ok_or_else(|| ApiError::not_found("revision"))?;
            if published_at.is_none() {
                return Err(ApiError::conflict("never_published", "Only previously published revisions can be restored"));
            }
            authorize(
                state,
                p,
                Permission::ProposePublish,
                ResourceScope::gateway(gw_id),
                "changes.propose.rollback",
                "gateway",
                Some(gw_id.to_string()),
            )
            .await?;
            let mut tx = state.db.begin().await?;
            let (gw, number) = next_number(&mut tx, gw_id).await?;
            if tnum == gw.active_revision {
                return Err(ApiError::conflict("already_active", format!("Revision {tnum} is already active")));
            }
            let mut snapshot: GatewaySnapshot = serde_json::from_value(snap).map_err(|_| ApiError::internal())?;
            snapshot.revision = number;
            // Re-validate, including certificate availability, before rollback.
            let mut issues = rustgate_contracts::snapshot::compile(&snapshot).err().unwrap_or_default();
            for c in &snapshot.certificates {
                let row: Option<(chrono::DateTime<chrono::Utc>, Uuid)> =
                    sqlx::query_as("SELECT not_after, key_secret_id FROM certificate_versions WHERE certificate_id = $1 AND version = $2")
                        .bind(c.id)
                        .bind(c.version)
                        .fetch_optional(&mut *tx)
                        .await?;
                match row {
                    None => issues.push(rustgate_contracts::snapshot::ValidationIssue {
                        code: "certificate_unavailable".into(),
                        message: format!("certificate {} v{} is no longer available", c.id, c.version),
                        route_id: None,
                    }),
                    Some((na, _)) if na <= state.clock.now() => issues.push(rustgate_contracts::snapshot::ValidationIssue {
                        code: "certificate_expired".into(),
                        message: format!("certificate {} v{} has expired", c.id, c.version),
                        route_id: None,
                    }),
                    _ => {}
                }
            }
            let rev_id = insert_revision(&mut tx, &gw, &snapshot, &issues, "rollback", Some(target), p.user_id).await?;
            tx.commit().await?;
            if !issues.is_empty() {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "rollback_invalid",
                    "The restored revision no longer validates",
                )
                .with_details(json!({"issues": issues, "revision_id": rev_id})));
            }
            Ok(Prepared {
                kind,
                resource_type: "gateway",
                resource_id: gw.id.to_string(),
                gateway_id: Some(gw.id),
                cluster_id: gw.cluster_id,
                service_id: None,
                environment: env_of(&gw.environment),
                base_version: gw.active_revision,
                payload: json!({"revision_id": rev_id, "revision_number": number, "rollback_of": target, "rollback_of_number": tnum, "digest": snapshot.digest()}),
                summary: format!("Roll back gateway {} to the content of revision {tnum} (new revision {number})", gw.name),
            })
        }
        ChangeKind::Scale => {
            let sid = req.service_id.ok_or_else(|| ApiError::invalid("service_id", "required"))?;
            let replicas = req.replicas.ok_or_else(|| ApiError::invalid("replicas", "required"))?;
            let expected = req.expected_version.ok_or_else(|| ApiError::invalid("expected_version", "required"))?;
            let (cluster_id, name, mode, version, current, env, max): (Uuid, String, String, i64, Option<i64>, String, i32) =
                sqlx::query_as(
                    "SELECT s.cluster_id, s.name, s.mode, s.spec_version, s.replicas, c.environment, c.max_replicas FROM services s
                 JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1 AND s.removed_at IS NULL",
                )
                .bind(sid)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| ApiError::not_found("service"))?;
            authorize(
                state,
                p,
                Permission::ScaleService,
                ResourceScope::service(cluster_id, sid),
                "changes.propose.scale",
                "service",
                Some(sid.to_string()),
            )
            .await?;
            let m = if mode == "global" { ServiceMode::Global } else { ServiceMode::Replicated };
            validate_scale(m, version, expected, replicas, max as i64).map_err(|e| match e {
                rustgate_domain::swarm::ScaleError::StaleVersion { .. } => ApiError::conflict("stale_service_version", e.to_string()),
                rustgate_domain::swarm::ScaleError::GlobalService => ApiError::conflict("global_service", e.to_string()),
                _ => ApiError::invalid("replicas", e.to_string()),
            })?;
            swarm_guard(state, cluster_id).await?;
            Ok(Prepared {
                kind,
                resource_type: "service",
                resource_id: sid.to_string(),
                gateway_id: None,
                cluster_id: Some(cluster_id),
                service_id: Some(sid),
                environment: env_of(&env),
                base_version: version,
                payload: json!({"replicas": replicas, "from": current}),
                summary: format!("Scale {name} from {} to {replicas}", current.map(|c| c.to_string()).unwrap_or_else(|| "?".into())),
            })
        }
        ChangeKind::Drain | ChangeKind::NodeActivate => {
            let nid = req.node_id.ok_or_else(|| ApiError::invalid("node_id", "required"))?;
            let (cluster_id, hostname, version, availability, env): (Uuid, String, i64, String, String) = sqlx::query_as(
                "SELECT n.cluster_id, n.hostname, n.spec_version, n.availability, c.environment FROM nodes n JOIN clusters c ON c.id = n.cluster_id
                 WHERE n.id = $1 AND n.removed_at IS NULL",
            )
            .bind(nid)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::not_found("node"))?;
            authorize(
                state,
                p,
                Permission::RequestDrain,
                ResourceScope::cluster(cluster_id),
                "changes.propose.availability",
                "node",
                Some(nid.to_string()),
            )
            .await?;
            swarm_guard(state, cluster_id).await?;
            let payload = if kind == ChangeKind::Drain {
                let preview = crate::api::swarm::drain_preview_for(state, cluster_id, nid)
                    .await?
                    .map_err(|e| ApiError::conflict("drain_rejected", e.to_string()))?;
                json!({"availability": "drain", "preview": preview})
            } else {
                if availability == "active" {
                    return Err(ApiError::conflict("already_active", "Node is already Active"));
                }
                json!({"availability": "active", "note": "Reactivation does not promise immediate rebalancing"})
            };
            Ok(Prepared {
                kind,
                resource_type: "node",
                resource_id: nid.to_string(),
                gateway_id: None,
                cluster_id: Some(cluster_id),
                service_id: None,
                environment: env_of(&env),
                base_version: version,
                payload,
                summary: if kind == ChangeKind::Drain {
                    format!("Drain worker {hostname}")
                } else {
                    format!("Set {hostname} back to Active")
                },
            })
        }
        ChangeKind::ServiceUpdate | ChangeKind::ServiceRollback => {
            let sid = req.service_id.ok_or_else(|| ApiError::invalid("service_id", "required"))?;
            let expected = req.expected_version.ok_or_else(|| ApiError::invalid("expected_version", "required"))?;
            let (cluster_id, name, version, image, previous, env): (Uuid, String, i64, String, Option<String>, String) = sqlx::query_as(
                "SELECT s.cluster_id, s.name, s.spec_version, s.image, s.previous_image, c.environment FROM services s JOIN clusters c ON c.id = s.cluster_id
                 WHERE s.id = $1 AND s.removed_at IS NULL",
            )
            .bind(sid)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::not_found("service"))?;
            authorize(
                state,
                p,
                Permission::UpdateService,
                ResourceScope::service(cluster_id, sid),
                "changes.propose.service_update",
                "service",
                Some(sid.to_string()),
            )
            .await?;
            if version != expected {
                return Err(ApiError::conflict(
                    "stale_service_version",
                    format!("service version {version} differs from expected {expected}"),
                ));
            }
            swarm_guard(state, cluster_id).await?;
            let (payload, summary) = if kind == ChangeKind::ServiceUpdate {
                let img = req.image.clone().ok_or_else(|| ApiError::invalid("image", "required"))?;
                if !is_pinned_digest(&img) {
                    return Err(ApiError::invalid("image", "must be pinned by digest: repository@sha256:<64 hex>"));
                }
                (
                    json!({"image": img, "from_image": image, "update_order": "one task at a time", "diff": [{"field": "image", "before": image, "after": img}]}),
                    format!("Roll out {img} to {name} one task at a time"),
                )
            } else {
                let prev =
                    previous.ok_or_else(|| ApiError::conflict("no_previous_spec", "Service has no previous spec to roll back to"))?;
                (
                    json!({"to_image": prev, "from_image": image, "note": "Service rollback restores the previous service spec; it does not restore application data"}),
                    format!("Roll back {name} to its previous spec ({prev})"),
                )
            };
            Ok(Prepared {
                kind,
                resource_type: "service",
                resource_id: sid.to_string(),
                gateway_id: None,
                cluster_id: Some(cluster_id),
                service_id: Some(sid),
                environment: env_of(&env),
                base_version: version,
                payload,
                summary,
            })
        }
        ChangeKind::Activate => {
            let gw = crate::api::routes::gateway_or_default(state, req.gateway_id).await?;
            authorize(
                state,
                p,
                Permission::ManageSystem,
                ResourceScope::gateway(gw.id),
                "changes.propose.activate",
                "gateway",
                Some(gw.id.to_string()),
            )
            .await?;
            if gw.environment == "production" {
                return Err(ApiError::conflict("already_production", "Gateway is already in production"));
            }
            let n = eligible_approvers(&state.db).await?;
            if n < 2 {
                return Err(ApiError::conflict(
                    "insufficient_accounts",
                    format!("Production activation requires two eligible accounts; {n} found"),
                ));
            }
            Ok(Prepared {
                kind,
                resource_type: "gateway",
                resource_id: gw.id.to_string(),
                gateway_id: Some(gw.id),
                cluster_id: gw.cluster_id,
                service_id: None,
                environment: Environment::Production,
                base_version: gw.version,
                payload: json!({"environment": "production"}),
                summary: format!("Activate gateway {} for production", gw.name),
            })
        }
    }
}

pub fn is_pinned_digest(image: &str) -> bool {
    match image.rsplit_once("@sha256:") {
        Some((repo, hex)) => !repo.is_empty() && hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        None => false,
    }
}

#[utoipa::path(post, path = "/api/v1/changes", tag = "changes", request_body = ProposeChange,
    responses((status = 201, body = Change), (status = 409, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn propose_change(
    State(state): State<AppState>,
    p: Principal,
    headers: HeaderMap,
    Json(req): Json<ProposeChange>,
) -> ApiResult<Response> {
    let key = idempotency::key_from(&headers)?;
    let req_digest = rustgate_domain::digest::digest_of(&req);
    if let Some(k) = &key {
        if let Some((s, body)) = idempotency::lookup(&state.db, p.user_id, k, &req_digest).await? {
            return Ok((s, Json(body)).into_response());
        }
    }
    let prep = prepare(&state, &p, &req).await?;
    authorize(
        &state,
        &p,
        kind_permission(prep.kind),
        ResourceScope { cluster_id: prep.cluster_id, gateway_id: prep.gateway_id, service_id: prep.service_id },
        &format!("changes.propose.{}", prep.kind.as_str()),
        prep.resource_type,
        Some(prep.resource_id.clone()),
    )
    .await?;
    let digest = change_digest(prep.kind, &prep.resource_id, &prep.payload, prep.base_version);
    let needs = requires_approval(prep.kind, prep.environment);
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO changes (id, kind, resource_type, resource_id, gateway_id, cluster_id, service_id, environment, payload, base_version, digest, summary,
           requires_approval, requested_by, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(id)
    .bind(prep.kind.as_str())
    .bind(prep.resource_type)
    .bind(&prep.resource_id)
    .bind(prep.gateway_id)
    .bind(prep.cluster_id)
    .bind(prep.service_id)
    .bind(prep.environment.as_str())
    .bind(&prep.payload)
    .bind(prep.base_version)
    .bind(&digest)
    .bind(&prep.summary)
    .bind(needs)
    .bind(p.user_id)
    .bind(if needs { "pending_approval" } else { "ready" })
    .execute(&mut *tx)
    .await?;
    let action = format!("changes.propose.{}", prep.kind.as_str());
    Audit::new(&action, "change", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .digest(digest.clone())
        .details(json!({"summary": prep.summary, "requires_approval": needs, "base_version": prep.base_version}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    let change = load_change(&state, id).await?;
    let body = serde_json::to_value(&change).unwrap();
    if let Some(k) = &key {
        idempotency::store(&state.db, p.user_id, k, &req_digest, StatusCode::CREATED, &body).await?;
    }
    state.publish("changes", Some(id.to_string()));
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct ChangeQuery {
    pub status: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/changes", tag = "changes", params(ChangeQuery), responses((status = 200, body = Vec<Change>)))]
pub async fn list_changes(State(state): State<AppState>, p: Principal, Query(q): Query<ChangeQuery>) -> ApiResult<Json<Vec<Change>>> {
    let rows: Vec<Change> =
        sqlx::query_as(&format!("{CHANGE_SELECT} WHERE ($1::text IS NULL OR c.status = $1) ORDER BY c.created_at DESC LIMIT 200"))
            .bind(&q.status)
            .fetch_all(&state.db)
            .await?;
    // only changes the user could at least view in scope
    Ok(Json(
        rows.into_iter()
            .filter(|c| {
                let s = scope_of(c);
                p.allowed(Permission::ViewRoutes, &s)
                    || p.allowed(Permission::ViewInventory, &s)
                    || p.allowed(Permission::ApproveChange, &s)
            })
            .collect(),
    ))
}

async fn detail(state: &AppState, p: &Principal, id: Uuid) -> ApiResult<ChangeDetail> {
    let change = load_change(state, id).await?;
    let approvals: Vec<ApprovalView> = sqlx::query_as(
        "SELECT a.id, a.approver, u.username AS approver_name, a.digest, a.base_version, a.created_at, a.expires_at
         FROM approvals a JOIN users u ON u.id = a.approver WHERE a.change_id = $1 AND a.revoked_at IS NULL ORDER BY a.created_at",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let job = match change.job_id {
        Some(j) => Some(load_job(state, j).await?),
        None => None,
    };
    let can_approve = change.requires_approval
        && change.requested_by != p.user_id
        && matches!(change.status.as_str(), "pending_approval" | "expired")
        && p.allowed(Permission::ApproveChange, &scope_of(&change))
        && p.allowed(kind_permission(ChangeKind::parse(&change.kind).unwrap_or(ChangeKind::Publish)), &scope_of(&change));
    Ok(ChangeDetail { change, approvals, job, can_approve })
}

#[utoipa::path(get, path = "/api/v1/changes/{id}", tag = "changes", params(("id" = Uuid, Path)), responses((status = 200, body = ChangeDetail)))]
pub async fn get_change(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<ChangeDetail>> {
    let d = detail(&state, &p, id).await?;
    let s = scope_of(&d.change);
    if !(p.allowed(Permission::ViewRoutes, &s) || p.allowed(Permission::ViewInventory, &s)) {
        return Err(ApiError::forbidden());
    }
    Ok(Json(d))
}

/// Current live base version for drift detection.
async fn live_base_version(state: &AppState, c: &Change) -> ApiResult<i64> {
    let kind = ChangeKind::parse(&c.kind).ok_or_else(ApiError::internal)?;
    let v: Option<(i64,)> = match kind {
        ChangeKind::Publish | ChangeKind::Rollback => {
            sqlx::query_as("SELECT active_revision FROM gateways WHERE id = $1").bind(c.gateway_id).fetch_optional(&state.db).await?
        }
        ChangeKind::Activate => {
            sqlx::query_as("SELECT version FROM gateways WHERE id = $1").bind(c.gateway_id).fetch_optional(&state.db).await?
        }
        ChangeKind::Scale | ChangeKind::ServiceUpdate | ChangeKind::ServiceRollback => {
            sqlx::query_as("SELECT spec_version FROM services WHERE id = $1 AND removed_at IS NULL")
                .bind(c.service_id)
                .fetch_optional(&state.db)
                .await?
        }
        ChangeKind::Drain | ChangeKind::NodeActivate => {
            let nid: Uuid = c.resource_id.parse().map_err(|_| ApiError::internal())?;
            sqlx::query_as("SELECT spec_version FROM nodes WHERE id = $1 AND removed_at IS NULL")
                .bind(nid)
                .fetch_optional(&state.db)
                .await?
        }
    };
    v.map(|x| x.0).ok_or_else(|| ApiError::conflict("resource_gone", "The target resource no longer exists"))
}

fn facts(c: &Change) -> ChangeFacts {
    ChangeFacts {
        id: c.id,
        kind: ChangeKind::parse(&c.kind).unwrap_or(ChangeKind::Publish),
        requester: c.requested_by,
        digest: c.digest.clone(),
        base_version: c.base_version,
        environment: env_of(&c.environment),
    }
}

#[derive(Deserialize, ToSchema)]
pub struct ApproveRequest {
    /// Must equal the change digest shown to the approver.
    pub digest: String,
}

#[utoipa::path(post, path = "/api/v1/changes/{id}/approve", tag = "changes", request_body = ApproveRequest, params(("id" = Uuid, Path)),
    responses((status = 200, body = ChangeDetail), (status = 403, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn approve_change(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<ApproveRequest>,
) -> ApiResult<Json<ChangeDetail>> {
    let change = load_change(&state, id).await?;
    let scope = scope_of(&change);
    authorize(&state, &p, Permission::ApproveChange, scope, "changes.approve", "change", Some(id.to_string())).await?;
    let kind = ChangeKind::parse(&change.kind).ok_or_else(ApiError::internal)?;
    authorize(&state, &p, kind_permission(kind), scope, "changes.approve", "change", Some(id.to_string())).await?;
    if !change.requires_approval {
        return Err(ApiError::conflict("approval_not_required", "This change does not require approval"));
    }
    if !matches!(change.status.as_str(), "pending_approval" | "expired") {
        return Err(ApiError::conflict("invalid_state", format!("Change is {}", change.status)));
    }
    if let Err(e) = check_approve(&facts(&change), p.user_id, &req.digest) {
        Audit::new("changes.approve", "change", "denied")
            .actor(p.user_id, &p.username)
            .resource(id)
            .digest(req.digest.clone())
            .details(json!({"reason": e.to_string()}))
            .write(&state.db)
            .await?;
        return Err(match e {
            ApprovalError::SelfApproval => ApiError::new(StatusCode::FORBIDDEN, "self_approval", e.to_string()),
            _ => ApiError::conflict("digest_mismatch", e.to_string()),
        });
    }
    let live = live_base_version(&state, &change).await?;
    if live != change.base_version {
        return Err(ApiError::conflict("drift", "The resource changed since the change was proposed; propose it again"));
    }
    let now = state.clock.now();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO approvals (id, change_id, approver, digest, base_version, expires_at) VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (change_id, approver) DO UPDATE SET expires_at = EXCLUDED.expires_at, created_at = now(), revoked_at = NULL",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .bind(p.user_id)
    .bind(&req.digest)
    .bind(change.base_version)
    .bind(approval_expiry(now))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE changes SET status = 'approved', updated_at = now(), version = version + 1 WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    Audit::new("changes.approve", "change", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .digest(req.digest.clone())
        .details(json!({"base_version": change.base_version, "expires_at": approval_expiry(now)}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("changes", Some(id.to_string()));
    Ok(Json(detail(&state, &p, id).await?))
}

#[derive(Serialize, ToSchema)]
pub struct Accepted {
    pub job_id: Uuid,
    pub change_id: Uuid,
    pub status: String,
}

#[utoipa::path(post, path = "/api/v1/changes/{id}/execute", tag = "changes", params(("id" = Uuid, Path), ("Idempotency-Key" = String, Header)),
    responses((status = 202, body = Accepted), (status = 403, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn execute_change(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>, headers: HeaderMap) -> ApiResult<Response> {
    let key = idempotency::require_key(&headers)?;
    let req_digest = rustgate_domain::digest::digest_of(&json!({"execute": id}));
    if let Some((s, body)) = idempotency::lookup(&state.db, p.user_id, &key, &req_digest).await? {
        return Ok((s, Json(body)).into_response());
    }
    let change = load_change(&state, id).await?;
    let scope = scope_of(&change);
    let kind = ChangeKind::parse(&change.kind).ok_or_else(ApiError::internal)?;
    // Recheck permissions immediately before execution.
    authorize(&state, &p, Permission::ExecuteChange, scope, "changes.execute", "change", Some(id.to_string())).await?;
    authorize(&state, &p, kind_permission(kind), scope, "changes.execute", "change", Some(id.to_string())).await?;
    if !matches!(change.status.as_str(), "ready" | "approved" | "pending_approval" | "expired") {
        return Err(ApiError::conflict("invalid_state", format!("Change is {}", change.status)));
    }
    let approvals: Vec<(Uuid, String, i64, chrono::DateTime<chrono::Utc>, bool)> =
        sqlx::query_as("SELECT approver, digest, base_version, expires_at, revoked_at IS NOT NULL FROM approvals WHERE change_id = $1")
            .bind(id)
            .fetch_all(&state.db)
            .await?;
    let approvals: Vec<ApprovalFacts> = approvals
        .into_iter()
        .map(|(approver, digest, base_version, expires_at, revoked)| ApprovalFacts { approver, digest, base_version, expires_at, revoked })
        .collect();
    let live = live_base_version(&state, &change).await?;
    if let Err(e) = check_execute(&facts(&change), &approvals, state.clock.now(), live) {
        let (code, status) = match e {
            ApprovalError::Drift => ("drift", Some("expired")),
            ApprovalError::Expired => ("approval_expired", Some("expired")),
            _ => ("approval_required", None),
        };
        if let Some(s) = status {
            sqlx::query("UPDATE changes SET status = $2, updated_at = now(), version = version + 1 WHERE id = $1")
                .bind(id)
                .bind(s)
                .execute(&state.db)
                .await?;
        }
        Audit::new("changes.execute", "change", "denied")
            .actor(p.user_id, &p.username)
            .resource(id)
            .digest(change.digest.clone())
            .details(json!({"reason": e.to_string()}))
            .write(&state.db)
            .await?;
        return Err(ApiError::conflict(code, e.to_string()));
    }
    if let Some(c) = change.cluster_id {
        if matches!(
            kind,
            ChangeKind::Scale | ChangeKind::Drain | ChangeKind::NodeActivate | ChangeKind::ServiceUpdate | ChangeKind::ServiceRollback
        ) {
            swarm_guard(&state, c).await?;
        }
    }
    let job_id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    let claimed = sqlx::query(
        "UPDATE changes SET status = 'queued', job_id = $2, updated_at = now(), version = version + 1
         WHERE id = $1 AND status IN ('ready','approved','pending_approval','expired') AND job_id IS NULL",
    )
    .bind(id)
    .bind(job_id)
    .execute(&mut *tx)
    .await?;
    if claimed.rows_affected() == 0 {
        return Err(ApiError::conflict("already_executing", "This change was already queued"));
    }
    sqlx::query("INSERT INTO jobs (id, change_id, kind, status, created_by) VALUES ($1,$2,$3,'queued',$4)")
        .bind(job_id)
        .bind(id)
        .bind(&change.kind)
        .bind(p.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO outbox (topic, payload) VALUES ('job.queued', $1)")
        .bind(json!({"job_id": job_id, "change_id": id}))
        .execute(&mut *tx)
        .await?;
    Audit::new("changes.execute", "change", "allowed")
        .actor(p.user_id, &p.username)
        .resource(id)
        .digest(change.digest.clone())
        .details(json!({"job_id": job_id}))
        .write(&mut *tx)
        .await?;
    let body = serde_json::to_value(Accepted { job_id, change_id: id, status: "queued".into() }).unwrap();
    idempotency::store(&mut *tx, p.user_id, &key, &req_digest, StatusCode::ACCEPTED, &body).await?;
    tx.commit().await?;
    state.job_wakeup.notify_waiters();
    state.publish("changes", Some(id.to_string()));
    Ok((StatusCode::ACCEPTED, Json(body)).into_response())
}

pub async fn load_job(state: &AppState, id: Uuid) -> ApiResult<Job> {
    sqlx::query_as("SELECT id, change_id, kind, status, progress, error, created_at, started_at, finished_at FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("job"))
}

#[utoipa::path(get, path = "/api/v1/jobs/{id}", tag = "changes", params(("id" = Uuid, Path)), responses((status = 200, body = Job)))]
pub async fn get_job(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<Job>> {
    let job = load_job(&state, id).await?;
    if let Some(c) = job.change_id {
        let change = load_change(&state, c).await?;
        let s = scope_of(&change);
        if !(p.allowed(Permission::ViewRoutes, &s) || p.allowed(Permission::ViewInventory, &s)) {
            return Err(ApiError::forbidden());
        }
    }
    Ok(Json(job))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct AuditEntry {
    pub id: i64,
    pub at: chrono::DateTime<chrono::Utc>,
    pub actor: Option<Uuid>,
    pub actor_name: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub result: String,
    pub request_id: Option<String>,
    pub payload_digest: Option<String>,
    #[schema(value_type = Object)]
    pub details: Value,
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct AuditQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub result: Option<String>,
    pub resource_id: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/audit", tag = "changes", params(AuditQuery), responses((status = 200, body = Page<AuditEntry>)))]
pub async fn list_audit(State(state): State<AppState>, p: Principal, Query(q): Query<AuditQuery>) -> ApiResult<Json<Page<AuditEntry>>> {
    crate::auth::authorize_global(&state, &p, Permission::ViewAudit, "audit.list", "audit").await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let (ct, cid) = match q.cursor.as_deref().and_then(decode_cursor) {
        Some((t, id)) => (Some(t), id.parse::<i64>().ok()),
        None => (None, None),
    };
    let rows: Vec<AuditEntry> = sqlx::query_as(
        "SELECT id, at, actor, actor_name, action, resource_type, resource_id, result, request_id, payload_digest, details FROM audit_log
         WHERE ($1::timestamptz IS NULL OR (at, id) < ($1, $2)) AND ($3::text IS NULL OR result = $3) AND ($4::text IS NULL OR resource_id = $4)
         ORDER BY at DESC, id DESC LIMIT $5",
    )
    .bind(ct)
    .bind(cid.unwrap_or(i64::MAX))
    .bind(&q.result)
    .bind(&q.resource_id)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let mut items = rows;
    let next = if items.len() as i64 > limit {
        items.truncate(limit as usize);
        items.last().map(|l| encode_cursor(l.at, &l.id.to_string()))
    } else {
        None
    };
    Ok(Json(Page { items, next_cursor: next }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sw06_pinned_digest_required() {
        assert!(is_pinned_digest(&format!("grafana/grafana@sha256:{}", "a".repeat(64))));
        assert!(!is_pinned_digest("grafana/grafana:latest"));
        assert!(!is_pinned_digest("grafana/grafana@sha256:abc"));
    }
}
