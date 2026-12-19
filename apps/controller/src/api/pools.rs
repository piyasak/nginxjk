//! Upstream pools (PX-02) and the authorized connectivity test (PX-05).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use rustgate_contracts::snapshot::{parse_target, HealthSpec, TargetSpec, Timeouts, DEFAULT_MAX_BODY_BYTES};
use rustgate_domain::netpolicy::check_destination;
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::routes::{gateway_or_default, ListQuery};
use crate::api::{created_with_etag, with_etag};
use crate::audit::Audit;
use crate::auth::{authorize, if_match, Principal};
use crate::error::{ApiError, ApiResult, FieldError};
use crate::services::compile::{load_gateway, settings_of};
use crate::state::AppState;
use rustgate_contracts::snapshot::GatewaySettings;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_pools, create_pool)).routes(routes!(get_pool, patch_pool)).routes(routes!(probe_pool))
}

#[derive(Serialize, ToSchema, sqlx::FromRow, Clone)]
pub struct Pool {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub name: String,
    pub kind: String,
    #[schema(value_type = Vec<TargetSpec>)]
    pub targets: Value,
    pub tls: bool,
    pub tls_server_name: Option<String>,
    #[schema(value_type = HealthSpec)]
    pub health: Value,
    #[schema(value_type = Timeouts)]
    pub timeouts: Value,
    pub max_body_bytes: i64,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub service_port: Option<i32>,
    pub endpoint_mode: Option<String>,
    pub archived: bool,
    pub version: i64,
    /// Static targets whose IP the gateway would refuse today. Checked only for IP
    /// literals: names are resolved by the probe and again by the proxy at connect time.
    #[sqlx(skip)]
    pub network_warnings: Vec<NetworkWarning>,
}

#[derive(Serialize, ToSchema, Clone)]
pub struct NetworkWarning {
    pub address: String,
    pub reason: String,
    /// The single-address network an administrator could approve; absent when the
    /// destination can never be allowed (metadata, link-local, management, unroutable).
    pub suggested_network: Option<String>,
}

pub(crate) fn network_warnings(pool: &Pool, settings: &GatewaySettings) -> Vec<NetworkWarning> {
    if pool.kind != "static" {
        return vec![];
    }
    let targets: Vec<TargetSpec> = serde_json::from_value(pool.targets.clone()).unwrap_or_default();
    targets
        .into_iter()
        .filter_map(|t| {
            let (host, _) = parse_target(&t.address)?;
            let ip: IpAddr = host.parse().ok()?;
            let err = check_destination(ip, &settings.approved_networks, &settings.management_networks).err()?;
            let suggested_network = err.approvable().then(|| if ip.is_ipv4() { format!("{ip}/32") } else { format!("{ip}/128") });
            Some(NetworkWarning { address: t.address, reason: err.to_string(), suggested_network })
        })
        .collect()
}

async fn annotate(state: &AppState, mut pool: Pool) -> ApiResult<Pool> {
    if let Some(gw) = load_gateway(&state.db, pool.gateway_id).await? {
        pool.network_warnings = network_warnings(&pool, &settings_of(&gw));
    }
    Ok(pool)
}

pub(crate) const POOL_COLUMNS: &str = "id, gateway_id, name, kind, targets, tls, tls_server_name, health, timeouts, max_body_bytes, cluster_id, service_id, service_port, endpoint_mode, archived_at IS NOT NULL AS archived, version";

pub async fn load_pool(state: &AppState, id: Uuid) -> ApiResult<Pool> {
    sqlx::query_as(&format!("SELECT {POOL_COLUMNS} FROM pools WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("pool"))
}

#[utoipa::path(get, path = "/api/v1/pools", tag = "pools", params(ListQuery), responses((status = 200, body = Vec<Pool>)))]
pub async fn list_pools(State(state): State<AppState>, p: Principal, Query(q): Query<ListQuery>) -> ApiResult<Json<Vec<Pool>>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "pools.list", "pool", None).await?;
    let mut pools: Vec<Pool> =
        sqlx::query_as(&format!("SELECT {POOL_COLUMNS} FROM pools WHERE gateway_id = $1 AND ($2 OR archived_at IS NULL) ORDER BY name"))
            .bind(gw.id)
            .bind(q.include_archived)
            .fetch_all(&state.db)
            .await?;
    let settings = settings_of(&gw);
    for pool in &mut pools {
        pool.network_warnings = network_warnings(pool, &settings);
    }
    Ok(Json(pools))
}

#[derive(Deserialize, ToSchema)]
pub struct CreatePool {
    pub gateway_id: Option<Uuid>,
    pub name: String,
    /// `static` (default) or `swarm`.
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub tls: bool,
    pub tls_server_name: Option<String>,
    pub health: Option<HealthSpec>,
    pub timeouts: Option<Timeouts>,
    pub max_body_bytes: Option<i64>,
    pub service_id: Option<Uuid>,
    pub service_port: Option<i32>,
    /// `vip` (service DNS over a shared overlay) or `published` (approved published endpoint).
    pub endpoint_mode: Option<String>,
}

fn default_kind() -> String {
    "static".into()
}

pub(crate) fn validate_pool(
    name: &str,
    kind: &str,
    targets: &[String],
    health: &HealthSpec,
    timeouts: &Timeouts,
    max_body: i64,
) -> ApiResult<()> {
    let mut errors = vec![];
    let f = |field: &str, m: &str| FieldError { field: field.into(), message: m.into() };
    if name.trim().is_empty() || name.len() > 100 {
        errors.push(f("name", "1-100 characters"));
    }
    if kind == "static" {
        if targets.is_empty() {
            errors.push(f("targets", "at least one target"));
        }
        for t in targets {
            if parse_target(t).is_none() {
                errors.push(f("targets", &format!("'{t}' must be host:port")));
            }
        }
    }
    if !health.path.starts_with('/') {
        errors.push(f("health.path", "must start with /"));
    }
    if health.interval_ms < 1000 || health.timeout_ms == 0 || health.timeout_ms >= health.interval_ms {
        errors.push(f("health", "interval >= 1s and 0 < timeout < interval"));
    }
    if health.unhealthy_threshold == 0 || health.healthy_threshold == 0 {
        errors.push(f("health", "thresholds must be positive"));
    }
    if timeouts.connect_ms == 0 || timeouts.response_header_ms == 0 || timeouts.upgrade_idle_ms == 0 {
        errors.push(f("timeouts", "must be positive"));
    }
    if max_body <= 0 || max_body > 1024 * 1024 * 1024 {
        errors.push(f("max_body_bytes", "between 1 byte and 1 GiB"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid_many(errors))
    }
}

#[utoipa::path(post, path = "/api/v1/pools", tag = "pools", request_body = CreatePool, responses((status = 201, body = Pool)))]
pub async fn create_pool(State(state): State<AppState>, p: Principal, Json(req): Json<CreatePool>) -> ApiResult<Response> {
    let gw = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "pools.create", "pool", None).await?;
    if req.kind != "static" && req.kind != "swarm" {
        return Err(ApiError::invalid("kind", "static or swarm"));
    }
    let health = req.health.clone().unwrap_or_default();
    let timeouts = req.timeouts.clone().unwrap_or_default();
    let max_body = req.max_body_bytes.unwrap_or(DEFAULT_MAX_BODY_BYTES as i64);
    validate_pool(&req.name, &req.kind, &req.targets, &health, &timeouts, max_body)?;
    let mut cluster_id = None;
    if req.kind == "swarm" {
        let sid = req.service_id.ok_or_else(|| ApiError::invalid("service_id", "required for swarm pools"))?;
        let (c,): (Uuid,) = sqlx::query_as("SELECT cluster_id FROM services WHERE id = $1 AND removed_at IS NULL")
            .bind(sid)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::invalid("service_id", "unknown service"))?;
        cluster_id = Some(c);
        if req.service_port.unwrap_or(0) <= 0 {
            return Err(ApiError::invalid("service_port", "required for swarm pools"));
        }
        if !matches!(req.endpoint_mode.as_deref().unwrap_or("vip"), "vip" | "published") {
            return Err(ApiError::invalid("endpoint_mode", "vip or published"));
        }
    }
    let targets: Vec<TargetSpec> = req.targets.iter().map(|t| TargetSpec { address: t.trim().to_string() }).collect();
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO pools (id, gateway_id, name, kind, targets, tls, tls_server_name, health, timeouts, max_body_bytes, cluster_id, service_id, service_port, endpoint_mode)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(id)
    .bind(gw.id)
    .bind(req.name.trim())
    .bind(&req.kind)
    .bind(json!(targets))
    .bind(req.tls)
    .bind(&req.tls_server_name)
    .bind(json!(health))
    .bind(json!(timeouts))
    .bind(max_body)
    .bind(cluster_id)
    .bind(req.service_id)
    .bind(req.service_port)
    .bind(if req.kind == "swarm" { Some(req.endpoint_mode.clone().unwrap_or_else(|| "vip".into())) } else { None })
    .execute(&mut *tx)
    .await?;
    Audit::new("pools.create", "pool", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"name": req.name, "kind": req.kind, "targets": targets}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("pools", Some(id.to_string()));
    let pool = annotate(&state, load_pool(&state, id).await?).await?;
    Ok(created_with_etag(pool.version, pool))
}

#[utoipa::path(get, path = "/api/v1/pools/{id}", tag = "pools", params(("id" = Uuid, Path)), responses((status = 200, body = Pool)))]
pub async fn get_pool(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let pool = load_pool(&state, id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(pool.gateway_id), "pools.get", "pool", Some(id.to_string()))
        .await?;
    let pool = annotate(&state, pool).await?;
    Ok(with_etag(pool.version, pool))
}

#[derive(Deserialize, ToSchema)]
pub struct PatchPool {
    pub name: Option<String>,
    pub targets: Option<Vec<String>>,
    pub tls: Option<bool>,
    pub tls_server_name: Option<String>,
    pub health: Option<HealthSpec>,
    pub timeouts: Option<Timeouts>,
    pub max_body_bytes: Option<i64>,
    pub service_port: Option<i32>,
    pub endpoint_mode: Option<String>,
    pub archived: Option<bool>,
}

#[utoipa::path(patch, path = "/api/v1/pools/{id}", tag = "pools", request_body = PatchPool, params(("id" = Uuid, Path)), responses((status = 200, body = Pool)))]
pub async fn patch_pool(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PatchPool>,
) -> ApiResult<Response> {
    let cur = load_pool(&state, id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(cur.gateway_id), "pools.update", "pool", Some(id.to_string()))
        .await?;
    let expected = if_match(&headers)?;
    let name = req.name.clone().unwrap_or(cur.name.clone());
    let targets: Vec<String> = match &req.targets {
        Some(t) => t.clone(),
        None => serde_json::from_value::<Vec<TargetSpec>>(cur.targets.clone()).unwrap_or_default().into_iter().map(|t| t.address).collect(),
    };
    let health = req.health.clone().unwrap_or_else(|| serde_json::from_value(cur.health.clone()).unwrap_or_default());
    let timeouts = req.timeouts.clone().unwrap_or_else(|| serde_json::from_value(cur.timeouts.clone()).unwrap_or_default());
    let max_body = req.max_body_bytes.unwrap_or(cur.max_body_bytes);
    validate_pool(&name, &cur.kind, &targets, &health, &timeouts, max_body)?;
    if req.archived == Some(true) {
        let (in_use,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM routes WHERE pool_id = $1 AND archived_at IS NULL").bind(id).fetch_one(&state.db).await?;
        if in_use > 0 {
            return Err(ApiError::conflict("pool_in_use", "Archive or repoint routes using this pool first"));
        }
    }
    let targets_json = json!(targets.iter().map(|t| TargetSpec { address: t.trim().to_string() }).collect::<Vec<_>>());
    let mut tx = state.db.begin().await?;
    let r = sqlx::query(
        "UPDATE pools SET name = $3, targets = $4, tls = $5, tls_server_name = $6, health = $7, timeouts = $8, max_body_bytes = $9,
           service_port = COALESCE($10, service_port), endpoint_mode = COALESCE($11, endpoint_mode),
           archived_at = CASE WHEN $12::bool IS NULL THEN archived_at WHEN $12 THEN now() ELSE NULL END,
           version = version + 1, updated_at = now() WHERE id = $1 AND version = $2",
    )
    .bind(id)
    .bind(expected)
    .bind(&name)
    .bind(&targets_json)
    .bind(req.tls.unwrap_or(cur.tls))
    .bind(req.tls_server_name.clone().or(cur.tls_server_name.clone()))
    .bind(json!(health))
    .bind(json!(timeouts))
    .bind(max_body)
    .bind(req.service_port)
    .bind(&req.endpoint_mode)
    .bind(req.archived)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::stale());
    }
    Audit::new("pools.update", "pool", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"name": name, "targets": targets_json}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("pools", Some(id.to_string()));
    let pool = annotate(&state, load_pool(&state, id).await?).await?;
    Ok(with_etag(pool.version, pool))
}

#[derive(Serialize, ToSchema)]
pub struct ProbeTarget {
    pub address: String,
    pub resolved: Vec<String>,
    pub allowed: bool,
    pub reason: Option<String>,
    pub reachable: Option<bool>,
    pub status: Option<u16>,
    pub latency_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct ProbeResult {
    pub pool_id: Uuid,
    /// Always `verified`: these are real connection attempts, unlike simulation.
    pub verification: String,
    pub targets: Vec<ProbeTarget>,
}

#[utoipa::path(post, path = "/api/v1/pools/{id}/probe", tag = "pools", params(("id" = Uuid, Path)), responses((status = 200, body = ProbeResult)))]
pub async fn probe_pool(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<ProbeResult>> {
    let pool = load_pool(&state, id).await?;
    authorize(&state, &p, Permission::ProbePool, ResourceScope::gateway(pool.gateway_id), "pools.probe", "pool", Some(id.to_string()))
        .await?;
    let gw = load_gateway(&state.db, pool.gateway_id).await?.ok_or_else(|| ApiError::not_found("gateway"))?;
    let settings = settings_of(&gw);
    let health: HealthSpec = serde_json::from_value(pool.health.clone()).unwrap_or_default();
    let targets: Vec<TargetSpec> = serde_json::from_value(pool.targets.clone()).unwrap_or_default();
    let mut out = vec![];
    for t in targets {
        let mut res = ProbeTarget {
            address: t.address.clone(),
            resolved: vec![],
            allowed: false,
            reason: None,
            reachable: None,
            status: None,
            latency_ms: None,
        };
        let Some((host, port)) = parse_target(&t.address) else {
            res.reason = Some("invalid target".into());
            out.push(res);
            continue;
        };
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => match tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host.as_str(), port))).await {
                Ok(Ok(a)) => a.collect(),
                _ => {
                    res.reason = Some("name resolution failed".into());
                    out.push(res);
                    continue;
                }
            },
        };
        res.resolved = addrs.iter().map(|a| a.to_string()).collect();
        let allowed = addrs.iter().find(|a| check_destination(a.ip(), &settings.approved_networks, &settings.management_networks).is_ok());
        let Some(addr) = allowed.copied() else {
            res.reason = addrs
                .first()
                .map(|a| check_destination(a.ip(), &settings.approved_networks, &settings.management_networks).unwrap_err().to_string());
            out.push(res);
            continue;
        };
        res.allowed = true;
        let started = Instant::now();
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(health.timeout_ms.max(500)));
        if host.parse::<IpAddr>().is_err() {
            b = b.resolve(&host, addr);
        }
        let client = b.build().map_err(|_| ApiError::internal())?;
        let scheme = if pool.tls { "https" } else { "http" };
        let url_host = if host.parse::<IpAddr>().is_ok() { addr.ip().to_string() } else { host.clone() };
        let url_host = if url_host.contains(':') { format!("[{url_host}]") } else { url_host };
        match client.get(format!("{scheme}://{url_host}:{port}{}", health.path)).send().await {
            Ok(r) => {
                res.reachable = Some(true);
                res.status = Some(r.status().as_u16());
            }
            Err(e) => {
                res.reachable = Some(false);
                res.reason = Some(if e.is_timeout() { "timed out".into() } else { "connection failed".into() });
            }
        }
        res.latency_ms = Some(started.elapsed().as_millis() as u64);
        out.push(res);
    }
    Audit::new("pools.probe", "pool", "succeeded").actor(p.user_id, &p.username).resource(id).write(&state.db).await?;
    Ok(Json(ProbeResult { pool_id: id, verification: "verified".into(), targets: out }))
}
