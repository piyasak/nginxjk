//! Build an immutable candidate snapshot from draft configuration (PX-06, SW-02).

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use rustgate_contracts::snapshot::{
    compile, parse_target, CertRef, GatewaySettings, GatewaySnapshot, HealthSpec, PolicySpec, PoolSpec, RouteSpec, TargetSpec, Timeouts,
    ValidationIssue,
};
use rustgate_domain::netpolicy::check_destination;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::ApiResult;

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct GatewayRow {
    pub id: Uuid,
    pub name: String,
    pub environment: String,
    pub cluster_id: Option<Uuid>,
    pub trusted_proxies: Vec<String>,
    pub approved_networks: Vec<String>,
    pub management_networks: Vec<String>,
    pub proxy_networks: Vec<String>,
    pub proxy_admin_url: String,
    pub active_revision: i64,
    pub acknowledged_digest: Option<String>,
    pub observed_revision: Option<i64>,
    pub observed_digest: Option<String>,
    pub observed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub proxy_ready: Option<bool>,
    pub deploying: bool,
    pub version: i64,
}

pub const GATEWAY_COLUMNS: &str = "id, name, environment, cluster_id, trusted_proxies, approved_networks, management_networks, proxy_networks, proxy_admin_url, active_revision, acknowledged_digest, observed_revision, observed_digest, observed_at, proxy_ready, deploying, version";

pub async fn load_gateway<'e, E: sqlx::PgExecutor<'e>>(db: E, id: Uuid) -> sqlx::Result<Option<GatewayRow>> {
    sqlx::query_as(&format!("SELECT {GATEWAY_COLUMNS} FROM gateways WHERE id = $1")).bind(id).fetch_optional(db).await
}

pub fn parse_nets(v: &[String]) -> Vec<IpNet> {
    v.iter().filter_map(|s| s.parse().ok()).collect()
}

pub fn settings_of(g: &GatewayRow) -> GatewaySettings {
    GatewaySettings {
        trusted_proxies: parse_nets(&g.trusted_proxies),
        approved_networks: parse_nets(&g.approved_networks),
        management_networks: parse_nets(&g.management_networks),
    }
}

#[derive(sqlx::FromRow)]
struct RouteRow {
    id: Uuid,
    host: String,
    prefix: String,
    pool_id: Uuid,
    policy_id: Option<Uuid>,
    certificate_id: Option<Uuid>,
    strip_prefix: bool,
    websocket: bool,
    force_https: bool,
}

#[derive(sqlx::FromRow)]
struct PoolRow {
    id: Uuid,
    name: String,
    kind: String,
    targets: Value,
    tls: bool,
    tls_server_name: Option<String>,
    health: Value,
    timeouts: Value,
    max_body_bytes: i64,
    service_id: Option<Uuid>,
    service_port: Option<i32>,
    endpoint_mode: Option<String>,
    archived_at: Option<chrono::DateTime<chrono::Utc>>,
}

fn issue(code: &str, message: String, route_id: Option<Uuid>) -> ValidationIssue {
    ValidationIssue { code: code.into(), message, route_id }
}

/// Assemble the candidate snapshot and collect validation issues beyond the structural
/// checks performed by `contracts::snapshot::compile`.
pub async fn build_candidate(
    db: &PgPool,
    gw: &GatewayRow,
    number: i64,
    stale_after_secs: i64,
) -> ApiResult<(GatewaySnapshot, Vec<ValidationIssue>)> {
    let settings = settings_of(gw);
    let mut issues = Vec::new();
    let routes: Vec<RouteRow> = sqlx::query_as(
        "SELECT id, host, prefix, pool_id, policy_id, certificate_id, strip_prefix, websocket, force_https
         FROM routes WHERE gateway_id = $1 AND archived_at IS NULL AND enabled ORDER BY host, prefix",
    )
    .bind(gw.id)
    .fetch_all(db)
    .await?;
    let pool_ids: Vec<Uuid> = routes.iter().map(|r| r.pool_id).collect::<HashSet<_>>().into_iter().collect();
    let policy_ids: Vec<Uuid> = routes.iter().filter_map(|r| r.policy_id).collect::<HashSet<_>>().into_iter().collect();
    let cert_ids: Vec<Uuid> = routes.iter().filter_map(|r| r.certificate_id).collect::<HashSet<_>>().into_iter().collect();

    let pool_rows: Vec<PoolRow> = sqlx::query_as(
        "SELECT id, name, kind, targets, tls, tls_server_name, health, timeouts, max_body_bytes, service_id, service_port, endpoint_mode, archived_at
         FROM pools WHERE id = ANY($1) ORDER BY name",
    )
    .bind(&pool_ids)
    .fetch_all(db)
    .await?;
    let mut pools = Vec::new();
    for p in pool_rows {
        if p.archived_at.is_some() {
            issues.push(issue("archived_pool", format!("pool '{}' is archived", p.name), None));
            continue;
        }
        let health: HealthSpec = serde_json::from_value(p.health.clone()).unwrap_or_default();
        let timeouts: Timeouts = serde_json::from_value(p.timeouts.clone()).unwrap_or_default();
        let mut targets: Vec<TargetSpec> = serde_json::from_value(p.targets.clone()).unwrap_or_default();
        let mut swarm_service_id = None;
        if p.kind == "swarm" {
            match swarm_targets(db, gw, &p, stale_after_secs).await? {
                Ok((t, ext)) => {
                    targets = t;
                    swarm_service_id = Some(ext);
                }
                Err(i) => issues.push(i),
            }
        }
        for t in &targets {
            if let Some((h, _)) = parse_target(&t.address) {
                if let Ok(ip) = h.parse::<IpAddr>() {
                    if let Err(e) = check_destination(ip, &settings.approved_networks, &settings.management_networks) {
                        issues.push(issue("destination_not_allowed", format!("pool '{}': {e}", p.name), None));
                    }
                }
            }
        }
        pools.push(PoolSpec {
            id: p.id,
            name: p.name,
            kind: p.kind,
            targets,
            tls: p.tls,
            tls_server_name: p.tls_server_name,
            health,
            timeouts,
            max_body_bytes: p.max_body_bytes.max(0) as u64,
            swarm_service_id,
        });
    }

    let policy_rows: Vec<(Uuid, String, Vec<String>, Vec<String>, Option<i32>, Option<i32>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as(
            "SELECT id, name, allow_cidrs, deny_cidrs, rate_per_sec, burst, archived_at FROM policies WHERE id = ANY($1) ORDER BY name",
        )
        .bind(&policy_ids)
        .fetch_all(db)
        .await?;
    let mut policies = Vec::new();
    for (id, name, allow, deny, rate, burst, archived) in policy_rows {
        if archived.is_some() {
            issues.push(issue("archived_policy", format!("policy '{name}' is archived"), None));
            continue;
        }
        policies.push(PolicySpec {
            id,
            name,
            allow_cidrs: parse_nets(&allow),
            deny_cidrs: parse_nets(&deny),
            rate_per_sec: rate.map(|r| r.max(0) as u32),
            burst: burst.map(|b| b.max(0) as u32),
        });
    }

    let cert_rows: Vec<(Uuid, i64, String, Vec<String>, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as(
            "SELECT c.id, v.version, v.fingerprint_sha256, v.sans, v.not_after, c.archived_at
         FROM certificates c JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version
         WHERE c.id = ANY($1)",
        )
        .bind(&cert_ids)
        .fetch_all(db)
        .await?;
    let now = chrono::Utc::now();
    let mut certificates = Vec::new();
    for (id, version, fp, sans, not_after, archived) in cert_rows {
        if archived.is_some() {
            issues.push(issue("archived_certificate", format!("certificate {id} is archived"), None));
            continue;
        }
        if not_after <= now {
            issues.push(issue("certificate_expired", format!("certificate {id} v{version} has expired"), None));
        }
        certificates.push(CertRef { id, version, fingerprint_sha256: fp, sans, not_after });
    }
    certificates.sort_by_key(|c| c.id);

    let snapshot = GatewaySnapshot {
        gateway_id: gw.id,
        revision: number,
        settings,
        routes: routes
            .into_iter()
            .map(|r| RouteSpec {
                id: r.id,
                host: r.host,
                prefix: r.prefix,
                pool_id: r.pool_id,
                policy_id: r.policy_id,
                certificate_id: r.certificate_id,
                strip_prefix: r.strip_prefix,
                websocket: r.websocket,
                force_https: r.force_https,
            })
            .collect(),
        pools,
        policies,
        certificates,
    };
    if let Err(more) = compile(&snapshot) {
        issues.extend(more);
    }
    Ok((snapshot, issues))
}

/// Resolve a Swarm-backed pool into targets. Uses the stable Docker service ID; names are
/// resolved from current inventory at compile time.
async fn swarm_targets(
    db: &PgPool,
    gw: &GatewayRow,
    p: &PoolRow,
    stale_after_secs: i64,
) -> ApiResult<Result<(Vec<TargetSpec>, String), ValidationIssue>> {
    let Some(service_id) = p.service_id else {
        return Ok(Err(issue("swarm_pool_without_service", format!("pool '{}' has no service", p.name), None)));
    };
    let row: Option<(String, String, Value, Value, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>, Uuid)> =
        sqlx::query_as(
            "SELECT s.external_id, s.name, s.networks, s.published_ports, s.removed_at, c.last_sync_at, c.id
         FROM services s JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1",
        )
        .bind(service_id)
        .fetch_optional(db)
        .await?;
    let Some((external_id, name, networks, published, removed, last_sync, cluster_id)) = row else {
        return Ok(Err(issue("unknown_service", format!("pool '{}' references an unknown service", p.name), None)));
    };
    if removed.is_some() {
        return Ok(Err(issue("service_removed", format!("service {name} no longer exists in the cluster"), None)));
    }
    let fresh = last_sync.map(|t| (chrono::Utc::now() - t).num_seconds() <= stale_after_secs).unwrap_or(false);
    if !fresh {
        return Ok(Err(issue(
            "inventory_stale",
            format!("inventory for service {name} is stale; reconnect the agent before publishing"),
            None,
        )));
    }
    let port = p.service_port.unwrap_or(0);
    if port <= 0 {
        return Ok(Err(issue("swarm_pool_without_port", format!("pool '{}' has no service port", p.name), None)));
    }
    match p.endpoint_mode.as_deref().unwrap_or("vip") {
        "vip" => {
            let svc_nets: Vec<String> = serde_json::from_value(networks).unwrap_or_default();
            let shared: Vec<&String> = svc_nets.iter().filter(|n| gw.proxy_networks.contains(n)).collect();
            if shared.is_empty() {
                return Ok(Err(issue(
                    "no_network_path",
                    format!(
                        "service {name} shares no overlay network with the proxy (proxy networks: [{}], service networks: [{}]). Attach the service to a shared overlay network or use an approved published endpoint",
                        gw.proxy_networks.join(", "),
                        svc_nets.join(", ")
                    ),
                    None,
                )));
            }
            Ok(Ok((vec![TargetSpec { address: format!("{name}:{port}") }], external_id)))
        }
        "published" => {
            let ports: Vec<rustgate_contracts::agent::PublishedPort> = serde_json::from_value(published).unwrap_or_default();
            let Some(pp) = ports.iter().find(|pp| pp.target_port as i32 == port && pp.protocol == "tcp") else {
                return Ok(Err(issue(
                    "port_not_published",
                    format!("service {name} does not publish container port {port}; publish it or use a shared overlay network"),
                    None,
                )));
            };
            let nodes: Vec<(Option<String>,)> = sqlx::query_as(
                "SELECT address FROM nodes WHERE cluster_id = $1 AND removed_at IS NULL AND state = 'ready' AND availability = 'active' ORDER BY hostname",
            )
            .bind(cluster_id)
            .fetch_all(db)
            .await?;
            let approved = parse_nets(&gw.approved_networks);
            let targets: Vec<TargetSpec> = nodes
                .into_iter()
                .filter_map(|(a,)| a)
                .filter(|a| a.parse::<IpAddr>().map(|ip| approved.iter().any(|n| n.contains(&ip))).unwrap_or(false))
                .map(|a| TargetSpec { address: format!("{a}:{}", pp.published_port) })
                .collect();
            if targets.is_empty() {
                return Ok(Err(issue(
                    "published_endpoint_not_approved",
                    format!(
                        "no node address for service {name} is inside an approved network; an administrator must approve the network first"
                    ),
                    None,
                )));
            }
            Ok(Ok((targets, external_id)))
        }
        other => Ok(Err(issue("invalid_endpoint_mode", format!("unknown endpoint mode {other}"), None))),
    }
}

/// Redacted, human-readable diff between two snapshots.
pub fn diff(before: Option<&GatewaySnapshot>, after: &GatewaySnapshot) -> Vec<Value> {
    let mut out = Vec::new();
    let empty = GatewaySnapshot {
        gateway_id: after.gateway_id,
        revision: 0,
        settings: GatewaySettings { trusted_proxies: vec![], approved_networks: vec![], management_networks: vec![] },
        routes: vec![],
        pools: vec![],
        policies: vec![],
        certificates: vec![],
    };
    let before = before.unwrap_or(&empty);
    fn section<T: serde::Serialize>(out: &mut Vec<Value>, kind: &str, a: &[T], b: &[T], key: impl Fn(&T) -> (Uuid, String)) {
        let am: BTreeMap<Uuid, (String, Value)> = a.iter().map(|x| (key(x).0, (key(x).1, serde_json::to_value(x).unwrap()))).collect();
        let bm: BTreeMap<Uuid, (String, Value)> = b.iter().map(|x| (key(x).0, (key(x).1, serde_json::to_value(x).unwrap()))).collect();
        for (id, (label, v)) in &bm {
            match am.get(id) {
                None => out.push(json!({"kind": kind, "id": id, "label": label, "change": "added", "after": v})),
                Some((_, old)) if old != v => {
                    let mut fields = vec![];
                    if let (Value::Object(o), Value::Object(n)) = (old, v) {
                        for (k, nv) in n {
                            if o.get(k) != Some(nv) {
                                fields.push(json!({"field": k, "before": o.get(k), "after": nv}));
                            }
                        }
                    }
                    out.push(json!({"kind": kind, "id": id, "label": label, "change": "modified", "fields": fields}));
                }
                _ => {}
            }
        }
        for (id, (label, v)) in &am {
            if !bm.contains_key(id) {
                out.push(json!({"kind": kind, "id": id, "label": label, "change": "removed", "before": v}));
            }
        }
    }
    section(&mut out, "route", &before.routes, &after.routes, |r| (r.id, format!("{}{}", r.host, r.prefix)));
    section(&mut out, "pool", &before.pools, &after.pools, |p| (p.id, p.name.clone()));
    section(&mut out, "policy", &before.policies, &after.policies, |p| (p.id, p.name.clone()));
    section(&mut out, "certificate", &before.certificates, &after.certificates, |c| (c.id, c.sans.join(",")));
    if before.settings != after.settings && !before.routes.is_empty() {
        out.push(json!({"kind": "settings", "change": "modified", "before": before.settings, "after": after.settings}));
    }
    rustgate_domain::redact::redact_json(&Value::Array(out)).as_array().cloned().unwrap_or_default()
}
