//! Overview, topology, route metrics and gateway settings (UI-01, OBS-01).
//! Values that cannot be observed are reported as `unknown`, never as healthy.

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use rustgate_contracts::proxy::{p95_from_buckets, TargetHealth};
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::with_etag;
use crate::audit::Audit;
use crate::auth::{authorize, if_match, Principal};
use crate::error::{ApiError, ApiResult};
use crate::services::compile::{GatewayRow, GATEWAY_COLUMNS};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(overview))
        .routes(routes!(topology))
        .routes(routes!(route_metrics))
        .routes(routes!(list_gateways))
        .routes(routes!(get_gateway, patch_gateway))
}

/// Proxy status is stale (unknown) after this many seconds without a poll.
const PROXY_STALE_SECS: i64 = 30;

#[derive(Serialize, ToSchema)]
pub struct Gateway {
    pub id: Uuid,
    pub name: String,
    pub environment: String,
    pub cluster_id: Option<Uuid>,
    pub trusted_proxies: Vec<String>,
    pub approved_networks: Vec<String>,
    pub management_networks: Vec<String>,
    pub proxy_networks: Vec<String>,
    pub active_revision: i64,
    pub acknowledged_digest: Option<String>,
    pub observed_revision: Option<i64>,
    pub observed_digest: Option<String>,
    pub observed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `ready`, `not_ready` or `unknown` (no recent status).
    pub proxy_state: String,
    /// `in_sync`, `drift`, `deploying` or `unknown`.
    pub sync_state: String,
    pub deploying: bool,
    pub version: i64,
}

fn gateway_view(g: &GatewayRow, now: chrono::DateTime<chrono::Utc>) -> Gateway {
    let fresh = g.observed_at.map(|t| (now - t).num_seconds() <= PROXY_STALE_SECS).unwrap_or(false);
    let proxy_state = match (fresh, g.proxy_ready) {
        (true, Some(true)) => "ready",
        (true, Some(false)) => "not_ready",
        _ => "unknown",
    };
    let sync_state = if g.deploying {
        "deploying"
    } else if !fresh || g.proxy_ready.is_none() {
        "unknown"
    } else {
        match (&g.acknowledged_digest, &g.observed_digest) {
            (Some(a), Some(o)) if a == o => "in_sync",
            (None, None) => "in_sync",
            _ => "drift",
        }
    };
    Gateway {
        id: g.id,
        name: g.name.clone(),
        environment: g.environment.clone(),
        cluster_id: g.cluster_id,
        trusted_proxies: g.trusted_proxies.clone(),
        approved_networks: g.approved_networks.clone(),
        management_networks: g.management_networks.clone(),
        proxy_networks: g.proxy_networks.clone(),
        active_revision: g.active_revision,
        acknowledged_digest: g.acknowledged_digest.clone(),
        observed_revision: g.observed_revision,
        observed_digest: g.observed_digest.clone(),
        observed_at: g.observed_at,
        proxy_state: proxy_state.into(),
        sync_state: sync_state.into(),
        deploying: g.deploying,
        version: g.version,
    }
}

async fn all_gateways(state: &AppState) -> ApiResult<Vec<GatewayRow>> {
    Ok(sqlx::query_as(&format!("SELECT {GATEWAY_COLUMNS} FROM gateways ORDER BY created_at")).fetch_all(&state.db).await?)
}

#[derive(Serialize, ToSchema)]
pub struct RouteHealth {
    pub route_id: Uuid,
    pub host: String,
    pub prefix: String,
    pub enabled: bool,
    pub published: bool,
    pub pool_name: String,
    pub healthy_targets: Option<i64>,
    pub total_targets: Option<i64>,
    pub requests_15m: i64,
    pub errors_5xx_15m: i64,
    pub p95_ms_15m: Option<f64>,
    /// `healthy`, `degraded`, `down` or `unknown`.
    pub health: String,
}

#[derive(Serialize, ToSchema)]
pub struct ClusterSummary {
    pub id: Uuid,
    pub name: String,
    pub simulated: bool,
    pub freshness: String,
    pub quorum: String,
    pub nodes: i64,
    pub services: i64,
}

#[derive(Serialize, ToSchema)]
pub struct Overview {
    pub gateways: Vec<Gateway>,
    pub routes: Vec<RouteHealth>,
    pub clusters: Vec<ClusterSummary>,
    pub open_alerts: Option<i64>,
    pub open_incidents: Option<i64>,
    pub pending_changes: i64,
    pub expiring_certificates: i64,
    pub profile: String,
    pub generated_at: chrono::DateTime<chrono::Utc>,
}

fn targets_of(last_status: &Option<Value>) -> Option<Vec<TargetHealth>> {
    last_status.as_ref().and_then(|v| v.get("targets")).and_then(|t| serde_json::from_value(t.clone()).ok())
}

async fn route_health(state: &AppState, p: &Principal, gw: &GatewayRow) -> ApiResult<Vec<RouteHealth>> {
    if !p.allowed(Permission::ViewRoutes, &ResourceScope::gateway(gw.id))
        && !p.allowed(Permission::ViewHealth, &ResourceScope::gateway(gw.id))
    {
        return Ok(vec![]);
    }
    let now = state.clock.now();
    let (last_status,): (Option<Value>,) =
        sqlx::query_as("SELECT last_status FROM gateways WHERE id = $1").bind(gw.id).fetch_one(&state.db).await?;
    let fresh = gw.observed_at.map(|t| (now - t).num_seconds() <= PROXY_STALE_SECS).unwrap_or(false);
    let targets = if fresh { targets_of(&last_status) } else { None };
    // Routes in the active published snapshot.
    let active: Option<(Value,)> = sqlx::query_as("SELECT snapshot FROM revisions WHERE gateway_id = $1 AND number = $2")
        .bind(gw.id)
        .bind(gw.active_revision)
        .fetch_optional(&state.db)
        .await?;
    let published_ids: Vec<Uuid> = active
        .and_then(|(s,)| s.get("routes").cloned())
        .and_then(|r| serde_json::from_value::<Vec<Value>>(r).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|r| r.get("id").and_then(|i| i.as_str()).and_then(|i| i.parse().ok()))
        .collect();
    let rows: Vec<(Uuid, String, String, bool, Uuid, String)> = sqlx::query_as(
        "SELECT r.id, r.host, r.prefix, r.enabled, r.pool_id, p.name FROM routes r JOIN pools p ON p.id = r.pool_id
         WHERE r.gateway_id = $1 AND r.archived_at IS NULL ORDER BY r.host, r.prefix",
    )
    .bind(gw.id)
    .fetch_all(&state.db)
    .await?;
    let metrics: Vec<(Uuid, i64, i64, Vec<Value>)> = sqlx::query_as(
        "SELECT route_id, SUM(requests)::bigint, SUM(errors_5xx)::bigint, array_agg(latency_buckets) FROM metric_samples
         WHERE gateway_id = $1 AND sampled_at > $2 AND route_id IS NOT NULL GROUP BY route_id",
    )
    .bind(gw.id)
    .bind(now - chrono::Duration::minutes(15))
    .fetch_all(&state.db)
    .await?;
    let mut out = vec![];
    for (id, host, prefix, enabled, pool_id, pool_name) in rows {
        let published = published_ids.contains(&id);
        let (healthy, total) = match &targets {
            Some(t) if published => {
                let in_pool: Vec<&TargetHealth> = t.iter().filter(|x| x.pool_id == pool_id).collect();
                (Some(in_pool.iter().filter(|x| x.healthy).count() as i64), Some(in_pool.len() as i64))
            }
            _ => (None, None),
        };
        let m = metrics.iter().find(|m| m.0 == id);
        let requests = m.map(|m| m.1).unwrap_or(0);
        let errors = m.map(|m| m.2).unwrap_or(0);
        let p95 = m.and_then(|m| {
            let mut sum = vec![0u64; rustgate_contracts::proxy::LATENCY_BUCKETS_MS.len()];
            for b in &m.3 {
                if let Ok(v) = serde_json::from_value::<Vec<u64>>(b.clone()) {
                    for (i, c) in v.iter().enumerate() {
                        if let Some(s) = sum.get_mut(i) {
                            *s += c;
                        }
                    }
                }
            }
            p95_from_buckets(&sum)
        });
        let health = match (healthy, total) {
            (Some(h), Some(t)) if t > 0 && h == t => {
                if requests >= 20 && errors * 20 >= requests {
                    "degraded"
                } else {
                    "healthy"
                }
            }
            (Some(0), Some(_)) => "down",
            (Some(_), Some(_)) => "degraded",
            _ => "unknown",
        };
        out.push(RouteHealth {
            route_id: id,
            host,
            prefix,
            enabled,
            published,
            pool_name,
            healthy_targets: healthy,
            total_targets: total,
            requests_15m: requests,
            errors_5xx_15m: errors,
            p95_ms_15m: p95,
            health: health.into(),
        });
    }
    Ok(out)
}

#[utoipa::path(get, path = "/api/v1/overview", tag = "overview", responses((status = 200, body = Overview)))]
pub async fn overview(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Overview>> {
    let now = state.clock.now();
    let gws = all_gateways(&state).await?;
    let mut gateways = vec![];
    let mut routes = vec![];
    for g in &gws {
        if p.allowed(Permission::ViewHealth, &ResourceScope::gateway(g.id))
            || p.allowed(Permission::ViewRoutes, &ResourceScope::gateway(g.id))
        {
            gateways.push(gateway_view(g, now));
            routes.extend(route_health(&state, &p, g).await?);
        }
    }
    let cluster_rows: Vec<(Uuid, String, bool)> =
        sqlx::query_as("SELECT id, name, simulated FROM clusters ORDER BY name").fetch_all(&state.db).await?;
    let mut clusters = vec![];
    for (id, name, simulated) in cluster_rows {
        if !p.allowed(Permission::ViewInventory, &ResourceScope::cluster(id)) {
            continue;
        }
        let (fresh, last) = crate::services::inventory::freshness(&state, id).await?;
        let q = crate::services::inventory::quorum(&state, id).await?;
        let (nodes, services): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM nodes WHERE cluster_id = $1 AND removed_at IS NULL), (SELECT COUNT(*) FROM services WHERE cluster_id = $1 AND removed_at IS NULL)",
        )
        .bind(id)
        .fetch_one(&state.db)
        .await?;
        clusters.push(ClusterSummary {
            id,
            name,
            simulated,
            freshness: match (last, fresh) {
                (None, _) => "unknown".into(),
                (_, true) => "fresh".into(),
                _ => "stale".into(),
            },
            quorum: serde_json::to_value(q.status).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_else(|| "unknown".into()),
            nodes,
            services,
        });
    }
    let can_events = p.event_clusters().map(|v| !v.is_empty()).unwrap_or(true);
    let scope = p.event_clusters();
    let open_alerts = if can_events {
        let (n,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM alerts WHERE status = 'open' AND ($1::uuid[] IS NULL OR cluster_id = ANY($1))")
                .bind(&scope)
                .fetch_one(&state.db)
                .await?;
        Some(n)
    } else {
        None
    };
    let open_incidents = if rustgate_domain::roles::has_anywhere(&p.grants, Permission::ViewIncidents) {
        let (n,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM incidents WHERE state NOT IN ('resolved','closed')").fetch_one(&state.db).await?;
        Some(n)
    } else {
        None
    };
    let (pending_changes,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM changes WHERE status IN ('pending_approval','approved','ready','queued')")
            .fetch_one(&state.db)
            .await?;
    let (expiring_certificates,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM certificates c JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version
         WHERE c.archived_at IS NULL AND v.not_after < $1",
    )
    .bind(now + chrono::Duration::days(30))
    .fetch_one(&state.db)
    .await?;
    Ok(Json(Overview {
        gateways,
        routes,
        clusters,
        open_alerts,
        open_incidents,
        pending_changes,
        expiring_certificates,
        profile: state.cfg.profile.clone(),
        generated_at: now,
    }))
}

#[derive(Serialize, ToSchema)]
pub struct TopologyNode {
    pub id: String,
    /// gateway, route, pool, target, service, cluster
    pub kind: String,
    pub label: String,
    /// healthy, degraded, down, unknown
    pub status: String,
    pub simulated: bool,
}

#[derive(Serialize, ToSchema)]
pub struct TopologyEdge {
    pub from: String,
    pub to: String,
}

#[derive(Serialize, ToSchema)]
pub struct Topology {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[utoipa::path(get, path = "/api/v1/topology", tag = "overview", responses((status = 200, body = Topology)))]
pub async fn topology(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Topology>> {
    let now = state.clock.now();
    let mut nodes = vec![];
    let mut edges = vec![];
    for g in all_gateways(&state).await? {
        if !p.allowed(Permission::ViewRoutes, &ResourceScope::gateway(g.id)) {
            continue;
        }
        let view = gateway_view(&g, now);
        let gid = format!("gateway:{}", g.id);
        nodes.push(TopologyNode {
            id: gid.clone(),
            kind: "gateway".into(),
            label: g.name.clone(),
            status: match view.proxy_state.as_str() {
                "ready" => "healthy",
                "not_ready" => "down",
                _ => "unknown",
            }
            .into(),
            simulated: false,
        });
        let routes = route_health(&state, &p, &g).await?;
        let (last_status,): (Option<Value>,) =
            sqlx::query_as("SELECT last_status FROM gateways WHERE id = $1").bind(g.id).fetch_one(&state.db).await?;
        let fresh = g.observed_at.map(|t| (now - t).num_seconds() <= PROXY_STALE_SECS).unwrap_or(false);
        let targets = if fresh { targets_of(&last_status).unwrap_or_default() } else { vec![] };
        let pools: Vec<(Uuid, String, String, Option<Uuid>, Option<Uuid>)> =
            sqlx::query_as("SELECT id, name, kind, service_id, cluster_id FROM pools WHERE gateway_id = $1 AND archived_at IS NULL")
                .bind(g.id)
                .fetch_all(&state.db)
                .await?;
        for r in &routes {
            let rid = format!("route:{}", r.route_id);
            nodes.push(TopologyNode {
                id: rid.clone(),
                kind: "route".into(),
                label: format!("{}{}", r.host, r.prefix),
                status: r.health.clone(),
                simulated: false,
            });
            edges.push(TopologyEdge { from: gid.clone(), to: rid.clone() });
            let pool_id: Option<(Uuid,)> =
                sqlx::query_as("SELECT pool_id FROM routes WHERE id = $1").bind(r.route_id).fetch_optional(&state.db).await?;
            if let Some((pid,)) = pool_id {
                edges.push(TopologyEdge { from: rid, to: format!("pool:{pid}") });
            }
        }
        for (pid, name, kind, service_id, cluster_id) in pools {
            let pnode = format!("pool:{pid}");
            let in_pool: Vec<&TargetHealth> = targets.iter().filter(|t| t.pool_id == pid).collect();
            let status = if in_pool.is_empty() {
                "unknown"
            } else if in_pool.iter().all(|t| t.healthy) {
                "healthy"
            } else if in_pool.iter().any(|t| t.healthy) {
                "degraded"
            } else {
                "down"
            };
            nodes.push(TopologyNode {
                id: pnode.clone(),
                kind: "pool".into(),
                label: format!("{name} ({kind})"),
                status: status.into(),
                simulated: false,
            });
            for t in in_pool {
                let tid = format!("target:{pid}:{}", t.address);
                nodes.push(TopologyNode {
                    id: tid.clone(),
                    kind: "target".into(),
                    label: t.address.clone(),
                    status: if t.healthy { "healthy" } else { "down" }.into(),
                    simulated: false,
                });
                edges.push(TopologyEdge { from: pnode.clone(), to: tid });
            }
            if let (Some(sid), Some(cid)) = (service_id, cluster_id) {
                if p.allowed(Permission::ViewInventory, &ResourceScope::service(cid, sid)) {
                    let svc: Option<(String, Option<i64>, i64, bool)> = sqlx::query_as(
                        "SELECT s.name, s.replicas, s.running_tasks, c.simulated FROM services s JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1",
                    )
                    .bind(sid)
                    .fetch_optional(&state.db)
                    .await?;
                    if let Some((sname, desired, running, simulated)) = svc {
                        let snode = format!("service:{sid}");
                        let (fresh, _) = crate::services::inventory::freshness(&state, cid).await?;
                        let status = if !fresh {
                            "unknown"
                        } else {
                            match desired {
                                Some(d) if running >= d => "healthy",
                                Some(_) if running > 0 => "degraded",
                                Some(_) => "down",
                                None if running > 0 => "healthy",
                                None => "unknown",
                            }
                        };
                        if !nodes.iter().any(|n| n.id == snode) {
                            nodes.push(TopologyNode {
                                id: snode.clone(),
                                kind: "service".into(),
                                label: sname,
                                status: status.into(),
                                simulated,
                            });
                        }
                        edges.push(TopologyEdge { from: pnode.clone(), to: snode });
                    }
                }
            }
        }
    }
    Ok(Json(Topology { nodes, edges }))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct MetricsQuery {
    pub route_id: Uuid,
    /// Window in minutes (default 60, max 1440).
    pub minutes: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct MetricPoint {
    pub at: chrono::DateTime<chrono::Utc>,
    pub requests: i64,
    pub errors_5xx: i64,
    pub p95_ms: Option<f64>,
    pub window_secs: f64,
}

#[utoipa::path(get, path = "/api/v1/metrics/routes", tag = "overview", params(MetricsQuery), responses((status = 200, body = Vec<MetricPoint>)))]
pub async fn route_metrics(
    State(state): State<AppState>,
    p: Principal,
    Query(q): Query<MetricsQuery>,
) -> ApiResult<Json<Vec<MetricPoint>>> {
    let (gw,): (Uuid,) = sqlx::query_as("SELECT gateway_id FROM routes WHERE id = $1")
        .bind(q.route_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("route"))?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw), "metrics.routes", "route", Some(q.route_id.to_string()))
        .await?;
    let minutes = q.minutes.unwrap_or(60).clamp(1, 1440);
    let rows: Vec<(chrono::DateTime<chrono::Utc>, i64, i64, Value, f64)> = sqlx::query_as(
        "SELECT sampled_at, requests, errors_5xx, latency_buckets, window_secs FROM metric_samples WHERE route_id = $1 AND sampled_at > $2 ORDER BY sampled_at",
    )
    .bind(q.route_id)
    .bind(state.clock.now() - chrono::Duration::minutes(minutes))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(at, requests, errors_5xx, b, window_secs)| MetricPoint {
                at,
                requests,
                errors_5xx,
                p95_ms: serde_json::from_value::<Vec<u64>>(b).ok().and_then(|v| p95_from_buckets(&v)),
                window_secs,
            })
            .collect(),
    ))
}

#[utoipa::path(get, path = "/api/v1/gateways", tag = "overview", responses((status = 200, body = Vec<Gateway>)))]
pub async fn list_gateways(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Gateway>>> {
    let now = state.clock.now();
    Ok(Json(
        all_gateways(&state)
            .await?
            .iter()
            .filter(|g| {
                p.allowed(Permission::ViewHealth, &ResourceScope::gateway(g.id))
                    || p.allowed(Permission::ViewRoutes, &ResourceScope::gateway(g.id))
            })
            .map(|g| gateway_view(g, now))
            .collect(),
    ))
}

#[utoipa::path(get, path = "/api/v1/gateways/{id}", tag = "overview", params(("id" = Uuid, Path)), responses((status = 200, body = Gateway)))]
pub async fn get_gateway(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let g = crate::services::compile::load_gateway(&state.db, id).await?.ok_or_else(|| ApiError::not_found("gateway"))?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(id), "gateways.get", "gateway", Some(id.to_string())).await?;
    Ok(with_etag(g.version, gateway_view(&g, state.clock.now())))
}

#[derive(Deserialize, ToSchema)]
pub struct PatchGateway {
    /// CIDRs of load balancers whose X-Forwarded-For is trusted.
    pub trusted_proxies: Option<Vec<String>>,
    /// Private networks static upstreams may use after approval.
    pub approved_networks: Option<Vec<String>>,
    /// Management networks that upstreams must never target.
    pub management_networks: Option<Vec<String>>,
    /// Overlay network names attached to the proxy (Swarm VIP reachability).
    pub proxy_networks: Option<Vec<String>>,
    pub cluster_id: Option<Uuid>,
}

fn validate_cidrs(field: &str, v: &[String]) -> ApiResult<Vec<String>> {
    if v.len() > 100 {
        return Err(ApiError::invalid(field, "at most 100 entries"));
    }
    v.iter()
        .map(|s| {
            let n: ipnet::IpNet = s.trim().parse().map_err(|_| ApiError::invalid(field, format!("'{s}' is not a CIDR")))?;
            Ok(n.trunc().to_string())
        })
        .collect()
}

/// Edit gateway network settings. Takes effect at the next published revision.
#[utoipa::path(patch, path = "/api/v1/gateways/{id}", tag = "overview", request_body = PatchGateway, params(("id" = Uuid, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = Gateway), (status = 412, body = crate::error::ErrorBody)))]
pub async fn patch_gateway(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PatchGateway>,
) -> ApiResult<Response> {
    authorize(&state, &p, Permission::ManageAllowlists, ResourceScope::gateway(id), "gateways.patch", "gateway", Some(id.to_string()))
        .await?;
    let expected = if_match(&headers)?;
    let trusted = req.trusted_proxies.as_deref().map(|v| validate_cidrs("trusted_proxies", v)).transpose()?;
    let approved = req.approved_networks.as_deref().map(|v| validate_cidrs("approved_networks", v)).transpose()?;
    let mgmt = req.management_networks.as_deref().map(|v| validate_cidrs("management_networks", v)).transpose()?;
    if let Some(n) = &req.proxy_networks {
        if n.iter().any(|x| x.is_empty() || x.len() > 128 || !x.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))) {
            return Err(ApiError::invalid("proxy_networks", "network names only"));
        }
    }
    let mut tx = state.db.begin().await?;
    let r = sqlx::query(
        "UPDATE gateways SET trusted_proxies = COALESCE($3, trusted_proxies), approved_networks = COALESCE($4, approved_networks),
            management_networks = COALESCE($5, management_networks), proxy_networks = COALESCE($6, proxy_networks),
            cluster_id = COALESCE($7, cluster_id), version = version + 1
         WHERE id = $1 AND version = $2",
    )
    .bind(id)
    .bind(expected)
    .bind(&trusted)
    .bind(&approved)
    .bind(&mgmt)
    .bind(&req.proxy_networks)
    .bind(req.cluster_id)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::stale());
    }
    Audit::new("gateways.patch", "gateway", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"trusted_proxies": trusted, "approved_networks": approved, "management_networks": mgmt, "proxy_networks": req.proxy_networks}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    let g = crate::services::compile::load_gateway(&state.db, id).await?.ok_or_else(|| ApiError::not_found("gateway"))?;
    state.publish("gateways", Some(id.to_string()));
    Ok(with_etag(g.version, gateway_view(&g, state.clock.now())))
}
