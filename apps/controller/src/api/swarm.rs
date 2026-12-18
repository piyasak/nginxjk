//! Swarm inventory, enrollment and drain preview (SW-01, SW-02, SW-04).
//! Reads come from the controller's reconciled inventory, never from a Docker socket.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use rustgate_domain::roles::{Permission, ResourceScope};
use rustgate_domain::swarm::{preview_drain, DrainError, DrainPreview, NodeView, QuorumReport, TaskView};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::created;
use crate::audit::Audit;
use crate::auth::{authorize, authorize_global, Principal};
use crate::crypto::{random_token, token_hash};
use crate::error::{ApiError, ApiResult};
use crate::services::inventory;
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_clusters, create_cluster))
        .routes(routes!(get_cluster))
        .routes(routes!(create_enrollment_token))
        .routes(routes!(list_identities))
        .routes(routes!(revoke_identity))
        .routes(routes!(list_nodes))
        .routes(routes!(list_services))
        .routes(routes!(get_service))
        .routes(routes!(drain_preview))
        .routes(routes!(approve_manager))
}

#[derive(Serialize, ToSchema)]
pub struct Cluster {
    pub id: Uuid,
    pub name: String,
    pub environment: String,
    pub swarm_id: Option<String>,
    /// True for demo-profile fixture clusters. Never true for a real Swarm.
    pub simulated: bool,
    pub last_sync_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `fresh`, `stale` or `unknown` (never synced). Stale inventory disables writes.
    pub freshness: String,
    #[schema(value_type = Object)]
    pub quorum: QuorumReport,
    pub max_replicas: i32,
    pub nodes: i64,
    pub services: i64,
    pub agents_online: i64,
}

async fn cluster_view(state: &AppState, id: Uuid) -> ApiResult<Cluster> {
    let (name, environment, swarm_id, simulated, last_sync_at, max_replicas): (
        String,
        String,
        Option<String>,
        bool,
        Option<chrono::DateTime<chrono::Utc>>,
        i32,
    ) = sqlx::query_as("SELECT name, environment, swarm_id, simulated, last_sync_at, max_replicas FROM clusters WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("cluster"))?;
    let (fresh, _) = inventory::freshness(state, id).await?;
    let quorum = inventory::quorum(state, id).await?;
    let (nodes, services, agents_online): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM nodes WHERE cluster_id = $1 AND removed_at IS NULL),
                (SELECT COUNT(*) FROM services WHERE cluster_id = $1 AND removed_at IS NULL),
                (SELECT COUNT(*) FROM agents WHERE cluster_id = $1 AND revoked_at IS NULL AND kind = 'agent' AND last_seen_at > $2)",
    )
    .bind(id)
    .bind(state.clock.now() - chrono::Duration::seconds(state.cfg.stale_after_secs))
    .fetch_one(&state.db)
    .await?;
    Ok(Cluster {
        id,
        name,
        environment,
        swarm_id,
        simulated,
        freshness: match (last_sync_at, fresh) {
            (None, _) => "unknown".into(),
            (Some(_), true) => "fresh".into(),
            (Some(_), false) => "stale".into(),
        },
        last_sync_at,
        quorum,
        max_replicas,
        nodes,
        services,
        agents_online,
    })
}

#[utoipa::path(get, path = "/api/v1/clusters", tag = "swarm", responses((status = 200, body = Vec<Cluster>)))]
pub async fn list_clusters(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Cluster>>> {
    let ids: Vec<(Uuid,)> = sqlx::query_as("SELECT id FROM clusters ORDER BY name").fetch_all(&state.db).await?;
    let mut out = vec![];
    for (id,) in ids {
        if p.allowed(Permission::ViewInventory, &ResourceScope::cluster(id))
            || p.allowed(Permission::ViewHealth, &ResourceScope::cluster(id))
        {
            out.push(cluster_view(&state, id).await?);
        }
    }
    Ok(Json(out))
}

#[utoipa::path(get, path = "/api/v1/clusters/{id}", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 200, body = Cluster)))]
pub async fn get_cluster(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<Cluster>> {
    authorize(&state, &p, Permission::ViewInventory, ResourceScope::cluster(id), "clusters.get", "cluster", Some(id.to_string())).await?;
    Ok(Json(cluster_view(&state, id).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateCluster {
    pub name: String,
    /// development or production
    pub environment: String,
    /// Demo profile only: a fixture cluster fed by the simulated agent adapter.
    #[serde(default)]
    pub simulated: bool,
    pub max_replicas: Option<i32>,
}

#[utoipa::path(post, path = "/api/v1/clusters", tag = "swarm", request_body = CreateCluster, responses((status = 201, body = Cluster)))]
pub async fn create_cluster(State(state): State<AppState>, p: Principal, Json(req): Json<CreateCluster>) -> ApiResult<Response> {
    authorize_global(&state, &p, Permission::ManageSystem, "clusters.create", "cluster").await?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::invalid("name", "1-64 characters"));
    }
    if !matches!(req.environment.as_str(), "development" | "production") {
        return Err(ApiError::invalid("environment", "development or production"));
    }
    if req.simulated && !state.cfg.demo() {
        return Err(ApiError::invalid("simulated", "simulated clusters exist only in the demo profile"));
    }
    let max = req.max_replicas.unwrap_or(rustgate_domain::swarm::DEFAULT_MAX_REPLICAS as i32);
    if !(1..=1000).contains(&max) {
        return Err(ApiError::invalid("max_replicas", "1-1000"));
    }
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO clusters (id, name, environment, simulated, max_replicas) VALUES ($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(name)
        .bind(&req.environment)
        .bind(req.simulated)
        .bind(max)
        .execute(&mut *tx)
        .await?;
    Audit::new("clusters.create", "cluster", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"name": name, "environment": req.environment, "simulated": req.simulated}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(created(cluster_view(&state, id).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateEnrollmentToken {
    /// agent or collector
    pub kind: String,
    /// Lifetime in minutes, 5-1440 (default 60).
    pub ttl_minutes: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct EnrollmentToken {
    pub id: Uuid,
    pub cluster_id: Uuid,
    pub kind: String,
    /// Shown once. Single use. Only its hash is stored.
    pub token: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Controller CA certificate the agent uses to authenticate the first connection.
    pub ca_pem: String,
}

#[utoipa::path(post, path = "/api/v1/clusters/{id}/enrollment-tokens", tag = "swarm", request_body = CreateEnrollmentToken,
    params(("id" = Uuid, Path)), responses((status = 201, body = EnrollmentToken)))]
pub async fn create_enrollment_token(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateEnrollmentToken>,
) -> ApiResult<Response> {
    authorize(&state, &p, Permission::EnrollAgents, ResourceScope::cluster(id), "enrollment.create", "cluster", Some(id.to_string()))
        .await?;
    if !matches!(req.kind.as_str(), "agent" | "collector") {
        return Err(ApiError::invalid("kind", "agent or collector"));
    }
    let ttl = req.ttl_minutes.unwrap_or(60);
    if !(5..=1440).contains(&ttl) {
        return Err(ApiError::invalid("ttl_minutes", "5-1440"));
    }
    let exists: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM clusters WHERE id = $1").bind(id).fetch_optional(&state.db).await?;
    exists.ok_or_else(|| ApiError::not_found("cluster"))?;
    let token = format!("rge_{}", random_token(32));
    let tid = Uuid::new_v4();
    let expires_at = state.clock.now() + chrono::Duration::minutes(ttl);
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO enrollment_tokens (id, cluster_id, token_hash, kind, expires_at, created_by) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(tid)
        .bind(id)
        .bind(token_hash(&token))
        .bind(&req.kind)
        .bind(expires_at)
        .bind(p.user_id)
        .execute(&mut *tx)
        .await?;
    Audit::new("enrollment.create", "enrollment_token", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(tid)
        .details(json!({"cluster_id": id, "kind": req.kind, "expires_at": expires_at}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(created(EnrollmentToken { id: tid, cluster_id: id, kind: req.kind, token, expires_at, ca_pem: state.pki.ca_pem.clone() }))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Identity {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub certificate_fingerprint: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[utoipa::path(get, path = "/api/v1/clusters/{id}/identities", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 200, body = Vec<Identity>)))]
pub async fn list_identities(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<Vec<Identity>>> {
    authorize(&state, &p, Permission::ViewInventory, ResourceScope::cluster(id), "identities.list", "cluster", Some(id.to_string()))
        .await?;
    let rows = sqlx::query_as(
        "SELECT id, kind, name, certificate_fingerprint, created_at, last_seen_at, revoked_at FROM agents WHERE cluster_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[utoipa::path(post, path = "/api/v1/identities/{id}/revoke", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn revoke_identity(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let (cluster_id,): (Uuid,) = sqlx::query_as("SELECT cluster_id FROM agents WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("identity"))?;
    authorize(&state, &p, Permission::EnrollAgents, ResourceScope::cluster(cluster_id), "identities.revoke", "agent", Some(id.to_string()))
        .await?;
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE agents SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1").bind(id).execute(&mut *tx).await?;
    Audit::new("identities.revoke", "agent", "succeeded").actor(p.user_id, &p.username).resource(id).write(&mut *tx).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Node {
    pub id: Uuid,
    pub external_id: String,
    pub hostname: String,
    pub role: String,
    pub availability: String,
    pub state: String,
    pub manager_reachability: Option<String>,
    pub leader: bool,
    pub spec_version: i64,
    pub nano_cpus: Option<i64>,
    pub memory_bytes: Option<i64>,
    #[schema(value_type = Object)]
    pub labels: Value,
    pub engine_version: Option<String>,
    pub address: Option<String>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
    pub running_tasks: i64,
}

#[derive(Serialize, ToSchema)]
pub struct Listing<T: Serialize> {
    pub items: Vec<T>,
    /// `fresh`, `stale` or `unknown`; stale data is shown with this label and disables writes.
    pub freshness: String,
    pub last_sync_at: Option<chrono::DateTime<chrono::Utc>>,
    pub simulated: bool,
}

async fn listing_meta(state: &AppState, cluster: Uuid) -> ApiResult<(String, Option<chrono::DateTime<chrono::Utc>>, bool)> {
    let (fresh, last) = inventory::freshness(state, cluster).await?;
    let (simulated,): (bool,) = sqlx::query_as("SELECT simulated FROM clusters WHERE id = $1").bind(cluster).fetch_one(&state.db).await?;
    let f = match (last, fresh) {
        (None, _) => "unknown",
        (Some(_), true) => "fresh",
        _ => "stale",
    };
    Ok((f.to_string(), last, simulated))
}

#[utoipa::path(get, path = "/api/v1/clusters/{id}/nodes", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 200, body = Listing<Node>)))]
pub async fn list_nodes(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<Listing<Node>>> {
    authorize(&state, &p, Permission::ViewInventory, ResourceScope::cluster(id), "nodes.list", "cluster", Some(id.to_string())).await?;
    let (freshness, last_sync_at, simulated) = listing_meta(&state, id).await?;
    let items: Vec<Node> = sqlx::query_as(
        "SELECT n.id, n.external_id, n.hostname, n.role, n.availability, n.state, n.manager_reachability, n.leader, n.spec_version, n.nano_cpus,
                n.memory_bytes, n.labels, n.engine_version, n.address, n.last_seen_at,
                (SELECT COUNT(*) FROM tasks t WHERE t.node_id = n.id AND t.state = 'running') AS running_tasks
         FROM nodes n WHERE n.cluster_id = $1 AND n.removed_at IS NULL ORDER BY n.role DESC, n.hostname",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Listing { items, freshness, last_sync_at, simulated }))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Service {
    pub id: Uuid,
    pub cluster_id: Uuid,
    pub external_id: String,
    pub name: String,
    pub mode: String,
    pub replicas: Option<i64>,
    pub running_tasks: i64,
    pub spec_version: i64,
    pub image: String,
    #[schema(value_type = Object)]
    pub networks: Value,
    #[schema(value_type = Object)]
    pub published_ports: Value,
    #[schema(value_type = Object)]
    pub constraints: Value,
    pub update_state: Option<String>,
    pub update_message: Option<String>,
    pub previous_image: Option<String>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
}

const SERVICE_COLUMNS: &str =
    "id, cluster_id, external_id, name, mode, replicas, running_tasks, spec_version, image, networks, published_ports, constraints,
    update_state, update_message, previous_image, last_seen_at";

#[utoipa::path(get, path = "/api/v1/clusters/{id}/services", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 200, body = Listing<Service>)))]
pub async fn list_services(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<Listing<Service>>> {
    let (freshness, last_sync_at, simulated) = listing_meta(&state, id).await?;
    let all: Vec<Service> =
        sqlx::query_as(&format!("SELECT {SERVICE_COLUMNS} FROM services WHERE cluster_id = $1 AND removed_at IS NULL ORDER BY name"))
            .bind(id)
            .fetch_all(&state.db)
            .await?;
    let items: Vec<Service> = all.into_iter().filter(|s| p.allowed(Permission::ViewInventory, &ResourceScope::service(id, s.id))).collect();
    if items.is_empty() && !p.allowed(Permission::ViewInventory, &ResourceScope::cluster(id)) {
        authorize(&state, &p, Permission::ViewInventory, ResourceScope::cluster(id), "services.list", "cluster", Some(id.to_string()))
            .await?;
    }
    Ok(Json(Listing { items, freshness, last_sync_at, simulated }))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Task {
    pub id: Uuid,
    pub external_id: String,
    pub node_hostname: Option<String>,
    pub slot: Option<i64>,
    pub desired_state: String,
    pub state: String,
    pub message: Option<String>,
    pub error: Option<String>,
    pub image: Option<String>,
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct ServiceSnapshot {
    pub spec_version: i64,
    #[schema(value_type = Object)]
    pub redacted_spec: Value,
    pub captured_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct ServiceDetail {
    #[serde(flatten)]
    pub service: Service,
    pub tasks: Vec<Task>,
    pub history: Vec<ServiceSnapshot>,
    pub freshness: String,
    pub simulated: bool,
}

#[utoipa::path(get, path = "/api/v1/services/{id}", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 200, body = ServiceDetail)))]
pub async fn get_service(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<ServiceDetail>> {
    let service: Service = sqlx::query_as(&format!("SELECT {SERVICE_COLUMNS} FROM services WHERE id = $1 AND removed_at IS NULL"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("service"))?;
    authorize(
        &state,
        &p,
        Permission::ViewInventory,
        ResourceScope::service(service.cluster_id, id),
        "services.get",
        "service",
        Some(id.to_string()),
    )
    .await?;
    let tasks = sqlx::query_as(
        "SELECT t.id, t.external_id, n.hostname AS node_hostname, t.slot, t.desired_state, t.state, t.message, t.error, t.image, t.updated_at
         FROM tasks t LEFT JOIN nodes n ON n.id = t.node_id WHERE t.service_id = $1 ORDER BY t.slot NULLS LAST, t.updated_at DESC LIMIT 200",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let history = sqlx::query_as(
        "SELECT spec_version, redacted_spec, captured_at FROM service_snapshots WHERE service_id = $1 ORDER BY spec_version DESC LIMIT 20",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let (freshness, _, simulated) = listing_meta(&state, service.cluster_id).await?;
    Ok(Json(ServiceDetail { service, tasks, history, freshness, simulated }))
}

/// Compute a drain preview from reconciled inventory. Outer error: storage failure.
pub async fn drain_preview_for(state: &AppState, cluster_id: Uuid, node_id: Uuid) -> ApiResult<Result<DrainPreview, DrainError>> {
    let (fresh, _) = inventory::freshness(state, cluster_id).await?;
    let node_rows: Vec<(Uuid, String, String, String, String, String, Value, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT id, external_id, hostname, role, availability, state, labels, nano_cpus, memory_bytes FROM nodes WHERE cluster_id = $1 AND removed_at IS NULL",
    )
    .bind(cluster_id)
    .fetch_all(&state.db)
    .await?;
    let Some(target) = node_rows.iter().find(|r| r.0 == node_id).map(|r| r.1.clone()) else {
        return Ok(Err(DrainError::UnknownNode));
    };
    let nodes: Vec<NodeView> = node_rows
        .into_iter()
        .map(|(_, ext, hostname, role, availability, st, labels, cpu, mem)| NodeView {
            node_id: ext,
            hostname,
            role,
            availability,
            state: st,
            labels: serde_json::from_value(labels).unwrap_or_default(),
            nano_cpus: cpu,
            memory_bytes: mem,
        })
        .collect();
    let task_rows: Vec<(String, String, String, Option<String>, String, Value, i64, i64, String)> = sqlx::query_as(
        "SELECT t.external_id, s.external_id, s.name, n.external_id, t.desired_state, s.constraints, s.reserve_nano_cpus, s.reserve_memory_bytes, s.mode
         FROM tasks t JOIN services s ON s.id = t.service_id LEFT JOIN nodes n ON n.id = t.node_id
         WHERE t.cluster_id = $1 AND s.removed_at IS NULL AND t.desired_state = 'running'",
    )
    .bind(cluster_id)
    .fetch_all(&state.db)
    .await?;
    let tasks: Vec<TaskView> = task_rows
        .into_iter()
        .map(|(tid, sid, sname, nid, desired, constraints, cpu, mem, mode)| TaskView {
            task_id: tid,
            service_id: sid,
            service_name: sname,
            node_id: nid,
            desired_state: desired,
            constraints: serde_json::from_value(constraints).unwrap_or_default(),
            reserve_nano_cpus: cpu,
            reserve_memory_bytes: mem,
            global: mode == "global",
        })
        .collect();
    let mut result = preview_drain(&target, &nodes, &tasks, !fresh);
    if let Ok(p) = &mut result {
        // Standalone containers are invisible to Swarm scheduling and to this preview.
        if !p.warnings.iter().any(|w| w.contains("standalone")) {
            p.warnings.push("Standalone (non-Swarm) containers on this node are not moved by drain".into());
        }
    }
    Ok(result)
}

#[derive(Serialize, ToSchema)]
pub struct DrainPreviewResponse {
    /// True when the drain may be proposed.
    pub allowed: bool,
    #[schema(value_type = Object)]
    pub preview: Option<DrainPreview>,
    pub error: Option<String>,
    pub verification: String,
}

#[utoipa::path(get, path = "/api/v1/nodes/{id}/drain-preview", tag = "swarm", params(("id" = Uuid, Path)), responses((status = 200, body = DrainPreviewResponse)))]
pub async fn drain_preview(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<DrainPreviewResponse>> {
    let (cluster_id,): (Uuid,) = sqlx::query_as("SELECT cluster_id FROM nodes WHERE id = $1 AND removed_at IS NULL")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("node"))?;
    authorize(
        &state,
        &p,
        Permission::ViewInventory,
        ResourceScope::cluster(cluster_id),
        "nodes.drain_preview",
        "node",
        Some(id.to_string()),
    )
    .await?;
    Ok(Json(match drain_preview_for(&state, cluster_id, id).await? {
        Ok(preview) => DrainPreviewResponse {
            allowed: true,
            preview: Some(preview),
            error: None,
            verification: "predicted from reconciled inventory".into(),
        },
        Err(e) => DrainPreviewResponse {
            allowed: false,
            preview: None,
            error: Some(e.to_string()),
            verification: "predicted from reconciled inventory".into(),
        },
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct ApproveManager {
    /// Hostname or Swarm node ID of a manager that is expected to join.
    pub node_ref: String,
}

/// Record an expected manager so SWM-01 marks its arrival as approved.
#[utoipa::path(post, path = "/api/v1/clusters/{id}/approved-managers", tag = "swarm", request_body = ApproveManager,
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn approve_manager(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<ApproveManager>,
) -> ApiResult<StatusCode> {
    authorize(
        &state,
        &p,
        Permission::ManageSystem,
        ResourceScope::cluster(id),
        "clusters.approve_manager",
        "cluster",
        Some(id.to_string()),
    )
    .await?;
    let r = req.node_ref.trim();
    if r.is_empty() || r.len() > 128 || !r.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)) {
        return Err(ApiError::invalid("node_ref", "hostname or node ID"));
    }
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO system_state (key, value) VALUES ('approved_manager_refs', jsonb_build_array($1::text))
         ON CONFLICT (key) DO UPDATE SET value = CASE WHEN system_state.value ? $1 THEN system_state.value ELSE system_state.value || jsonb_build_array($1::text) END,
           updated_at = now()",
    )
    .bind(r)
    .execute(&mut *tx)
    .await?;
    Audit::new("clusters.approve_manager", "cluster", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"node_ref": r}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
