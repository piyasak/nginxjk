//! Immutable gateway routing snapshot, its validation and the route simulator (PX-05/06).

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use rustgate_domain::digest::digest_of;
use rustgate_domain::host::{normalize_route_host, parse_request_host};
use rustgate_domain::path::{normalize_prefix, strip_prefix, validate_request_path};
use rustgate_domain::policy::{evaluate_cidr, resolve_client_ip, CidrDecision};
use rustgate_domain::routing::{RouteIndex, RouteMatch};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_RESPONSE_HEADER_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_UPGRADE_IDLE_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_PROBE_INTERVAL_MS: u64 = 10_000;
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct GatewaySettings {
    #[schema(value_type = Vec<String>)]
    pub trusted_proxies: Vec<IpNet>,
    /// Private networks upstream targets may live in.
    #[schema(value_type = Vec<String>)]
    pub approved_networks: Vec<IpNet>,
    /// Management endpoints the proxy must never connect to.
    #[schema(value_type = Vec<String>)]
    pub management_networks: Vec<IpNet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct RouteSpec {
    pub id: Uuid,
    pub host: String,
    pub prefix: String,
    pub pool_id: Uuid,
    pub policy_id: Option<Uuid>,
    pub certificate_id: Option<Uuid>,
    pub strip_prefix: bool,
    pub websocket: bool,
    pub force_https: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct HealthSpec {
    pub enabled: bool,
    pub path: String,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
}

impl Default for HealthSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/".into(),
            interval_ms: DEFAULT_PROBE_INTERVAL_MS,
            timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct Timeouts {
    pub connect_ms: u64,
    pub response_header_ms: u64,
    pub upgrade_idle_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            response_header_ms: DEFAULT_RESPONSE_HEADER_TIMEOUT_MS,
            upgrade_idle_ms: DEFAULT_UPGRADE_IDLE_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct TargetSpec {
    /// `host:port`. Resolved and checked against network policy at connection time.
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct PoolSpec {
    pub id: Uuid,
    pub name: String,
    /// `static` or `swarm`.
    pub kind: String,
    pub targets: Vec<TargetSpec>,
    pub tls: bool,
    pub tls_server_name: Option<String>,
    pub health: HealthSpec,
    pub timeouts: Timeouts,
    pub max_body_bytes: u64,
    /// Swarm service the pool was discovered from (stable Docker service ID).
    pub swarm_service_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct PolicySpec {
    pub id: Uuid,
    pub name: String,
    #[schema(value_type = Vec<String>)]
    pub allow_cidrs: Vec<IpNet>,
    #[schema(value_type = Vec<String>)]
    pub deny_cidrs: Vec<IpNet>,
    pub rate_per_sec: Option<u32>,
    pub burst: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct CertRef {
    pub id: Uuid,
    pub version: i64,
    pub fingerprint_sha256: String,
    pub sans: Vec<String>,
    pub not_after: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct GatewaySnapshot {
    pub gateway_id: Uuid,
    pub revision: i64,
    pub settings: GatewaySettings,
    pub routes: Vec<RouteSpec>,
    pub pools: Vec<PoolSpec>,
    pub policies: Vec<PolicySpec>,
    pub certificates: Vec<CertRef>,
}

impl GatewaySnapshot {
    /// Content digest. The revision number is part of the digest so that a rollback
    /// produces a new, distinguishable revision even with identical routing content.
    pub fn digest(&self) -> String {
        digest_of(self)
    }

    /// Digest of routing content only (excludes revision number); equal for a rollback
    /// and the revision it restores.
    pub fn content_digest(&self) -> String {
        let mut c = self.clone();
        c.revision = 0;
        digest_of(&c)
    }
}

/// Snapshot plus the digest the controller computed. The proxy recomputes and compares.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SnapshotEnvelope {
    pub digest: String,
    pub snapshot: GatewaySnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ValidationIssue {
    pub code: String,
    pub message: String,
    pub route_id: Option<Uuid>,
}

fn issue(code: &str, message: String, route_id: Option<Uuid>) -> ValidationIssue {
    ValidationIssue {
        code: code.into(),
        message,
        route_id,
    }
}

/// Validated, indexed snapshot ready for lookups.
#[derive(Debug, Clone)]
pub struct CompiledSnapshot {
    pub snapshot: GatewaySnapshot,
    pub index: RouteIndex,
}

/// Compile and validate a snapshot. Both controller and proxy run this independently.
pub fn compile(snapshot: &GatewaySnapshot) -> Result<CompiledSnapshot, Vec<ValidationIssue>> {
    let mut issues = Vec::new();
    for r in &snapshot.routes {
        match normalize_route_host(&r.host) {
            Ok(h) if h == r.host => {}
            Ok(_) => issues.push(issue("host_not_normalized", format!("host '{}' is not normalized", r.host), Some(r.id))),
            Err(e) => issues.push(issue("invalid_host", format!("host '{}': {e}", r.host), Some(r.id))),
        }
        match normalize_prefix(&r.prefix) {
            Ok(p) if p == r.prefix => {}
            Ok(_) => issues.push(issue("prefix_not_normalized", format!("prefix '{}' is not normalized", r.prefix), Some(r.id))),
            Err(e) => issues.push(issue("invalid_prefix", format!("prefix '{}': {e}", r.prefix), Some(r.id))),
        }
        match snapshot.pools.iter().find(|p| p.id == r.pool_id) {
            None => issues.push(issue("unknown_pool", format!("route {} references a missing pool", r.host), Some(r.id))),
            Some(p) if p.targets.is_empty() => {
                issues.push(issue("empty_pool", format!("pool '{}' has no targets", p.name), Some(r.id)))
            }
            Some(_) => {}
        }
        if let Some(pid) = r.policy_id {
            if !snapshot.policies.iter().any(|p| p.id == pid) {
                issues.push(issue("unknown_policy", format!("route {} references a missing policy", r.host), Some(r.id)));
            }
        }
        match r.certificate_id {
            Some(cid) => match snapshot.certificates.iter().find(|c| c.id == cid) {
                None => issues.push(issue("unknown_certificate", format!("route {} references a missing certificate", r.host), Some(r.id))),
                Some(c) => {
                    if !c.sans.iter().any(|s| rustgate_domain::cert::san_covers(s, &r.host)) {
                        issues.push(issue("certificate_host_mismatch", format!("certificate does not cover {}", r.host), Some(r.id)));
                    }
                }
            },
            None if r.force_https => issues.push(issue(
                "https_without_certificate",
                format!("route {} forces HTTPS but has no certificate", r.host),
                Some(r.id),
            )),
            None => {}
        }
    }
    for p in &snapshot.pools {
        for t in &p.targets {
            if parse_target(&t.address).is_none() {
                issues.push(issue("invalid_target", format!("pool '{}' target '{}' must be host:port", p.name, t.address), None));
            }
        }
        if p.max_body_bytes == 0 {
            issues.push(issue("invalid_body_limit", format!("pool '{}' body limit must be positive", p.name), None));
        }
        if p.timeouts.connect_ms == 0 || p.timeouts.response_header_ms == 0 {
            issues.push(issue("invalid_timeout", format!("pool '{}' timeouts must be positive", p.name), None));
        }
        if !p.health.path.starts_with('/') {
            issues.push(issue("invalid_probe_path", format!("pool '{}' probe path must be absolute", p.name), None));
        }
    }
    for p in &snapshot.policies {
        if p.rate_per_sec.is_some() != p.burst.is_some() {
            issues.push(issue("invalid_rate_limit", format!("policy '{}' needs both rate and burst", p.name), None));
        }
    }
    let index = match RouteIndex::build(
        snapshot
            .routes
            .iter()
            .enumerate()
            .map(|(i, r)| (r.host.as_str(), r.prefix.as_str(), i)),
    ) {
        Ok(i) => Some(i),
        Err(d) => {
            issues.push(issue(
                "duplicate_route",
                format!("duplicate route for {}{}", d.host, d.prefix),
                Some(snapshot.routes[d.second].id),
            ));
            None
        }
    };
    if !issues.is_empty() {
        return Err(issues);
    }
    Ok(CompiledSnapshot {
        snapshot: snapshot.clone(),
        index: index.expect("index built when no issues"),
    })
}

/// Split `host:port`; returns None if malformed.
pub fn parse_target(addr: &str) -> Option<(String, u16)> {
    let (h, p) = addr.rsplit_once(':')?;
    let port: u16 = p.parse().ok()?;
    if port == 0 || h.is_empty() {
        return None;
    }
    let host = h.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<IpAddr>().is_err() && normalize_route_host(host).is_err() {
        return None;
    }
    Some((host.to_string(), port))
}

// ------------------------------------------------------------------ simulator (PX-05)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SimulationRequest {
    pub host: String,
    pub path: String,
    #[serde(default = "default_method")]
    pub method: String,
    pub source_ip: String,
    #[serde(default)]
    pub forwarded_for: Option<String>,
    #[serde(default = "default_scheme")]
    pub scheme: String,
}

fn default_method() -> String {
    "GET".into()
}
fn default_scheme() -> String {
    "http".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SimulationResult {
    /// Predicted HTTP outcome: `proxy`, `redirect`, or an error status such as `404`.
    pub outcome: String,
    pub status: u16,
    pub route_id: Option<Uuid>,
    pub pool_id: Option<Uuid>,
    pub pool_name: Option<String>,
    pub policy_id: Option<Uuid>,
    pub client_ip: Option<String>,
    pub rewritten_path: Option<String>,
    pub candidate_targets: Vec<String>,
    pub explanation: Vec<String>,
    /// Always `predicted`: simulation never contacts upstreams.
    pub verification: String,
}

/// Predict how the proxy would treat a request. Pure: no I/O, no rate-limit quota use.
pub fn simulate(compiled: &CompiledSnapshot, req: &SimulationRequest) -> SimulationResult {
    let mut res = SimulationResult {
        outcome: String::new(),
        status: 0,
        route_id: None,
        pool_id: None,
        pool_name: None,
        policy_id: None,
        client_ip: None,
        rewritten_path: None,
        candidate_targets: vec![],
        explanation: vec![],
        verification: "predicted".into(),
    };
    let fail = |mut r: SimulationResult, status: u16, why: String| {
        r.outcome = status.to_string();
        r.status = status;
        r.explanation.push(why);
        r
    };
    let host = match parse_request_host(&req.host) {
        Ok(h) => h,
        Err(e) => return fail(res, 400, format!("Malformed host: {e}")),
    };
    let (path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (req.path.clone(), None),
    };
    if let Err(e) = validate_request_path(&path) {
        return fail(res, 400, format!("Rejected path before matching: {e}"));
    }
    let route = match compiled.index.lookup(&host, &path) {
        RouteMatch::UnknownHost => return fail(res, 404, format!("No route for host {host}")),
        RouteMatch::NoPrefix => return fail(res, 404, format!("Host {host} has no prefix matching {path}")),
        RouteMatch::Route(i) => &compiled.snapshot.routes[i],
    };
    res.route_id = Some(route.id);
    res.explanation.push(format!("Matched route {}{} (longest segment-aware prefix)", route.host, route.prefix));
    if route.force_https && req.scheme != "https" {
        res.outcome = "redirect".into();
        res.status = 308;
        res.explanation.push("Route forces HTTPS: plain HTTP is redirected".into());
        return res;
    }
    let peer: IpAddr = match req.source_ip.parse() {
        Ok(ip) => ip,
        Err(_) => return fail(res, 400, "Source IP is not a valid address".into()),
    };
    let client = resolve_client_ip(peer, req.forwarded_for.as_deref(), &compiled.snapshot.settings.trusted_proxies);
    res.client_ip = Some(client.to_string());
    if client != peer {
        res.explanation.push(format!("Client identity {client} taken from X-Forwarded-For via trusted proxy {peer}"));
    } else if req.forwarded_for.is_some() {
        res.explanation.push("X-Forwarded-For ignored: peer is not a trusted proxy".into());
    }
    if let Some(pid) = route.policy_id {
        if let Some(policy) = compiled.snapshot.policies.iter().find(|p| p.id == pid) {
            res.policy_id = Some(pid);
            if evaluate_cidr(client, &policy.allow_cidrs, &policy.deny_cidrs) == CidrDecision::Deny {
                return fail(res, 403, format!("Policy '{}' denies source {client}", policy.name));
            }
            res.explanation.push(format!("Policy '{}' allows source {client}", policy.name));
            if let (Some(rate), Some(burst)) = (policy.rate_per_sec, policy.burst) {
                res.explanation.push(format!("Rate limit {rate}/s with burst {burst} applies per client (not consumed by simulation)"));
            }
        }
    }
    let pool = compiled
        .snapshot
        .pools
        .iter()
        .find(|p| p.id == route.pool_id)
        .expect("compiled snapshot references existing pool");
    res.pool_id = Some(pool.id);
    res.pool_name = Some(pool.name.clone());
    res.candidate_targets = pool.targets.iter().map(|t| t.address.clone()).collect();
    let mut target = if route.strip_prefix {
        strip_prefix(&route.prefix, &path)
    } else {
        path.clone()
    };
    if let Some(q) = query {
        target.push('?');
        target.push_str(&q);
    }
    res.explanation.push(format!(
        "Forward {} {} to pool '{}' ({} target(s), round robin among healthy targets)",
        req.method,
        target,
        pool.name,
        pool.targets.len()
    ));
    if route.strip_prefix {
        res.explanation.push(format!("Prefix {} stripped", route.prefix));
    }
    res.rewritten_path = Some(target);
    res.outcome = "proxy".into();
    res.status = 200;
    res.explanation.push("Prediction only: reachability is verified separately by the connectivity test".into());
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> GatewaySnapshot {
        let pool = Uuid::from_u128(10);
        let policy = Uuid::from_u128(20);
        GatewaySnapshot {
            gateway_id: Uuid::from_u128(1),
            revision: 1,
            settings: GatewaySettings {
                trusted_proxies: vec!["10.9.0.0/16".parse().unwrap()],
                approved_networks: vec!["127.0.0.0/8".parse().unwrap()],
                management_networks: vec![],
            },
            routes: vec![
                RouteSpec {
                    id: Uuid::from_u128(100),
                    host: "shop.test".into(),
                    prefix: "/".into(),
                    pool_id: pool,
                    policy_id: None,
                    certificate_id: None,
                    strip_prefix: false,
                    websocket: false,
                    force_https: false,
                },
                RouteSpec {
                    id: Uuid::from_u128(101),
                    host: "shop.test".into(),
                    prefix: "/api".into(),
                    pool_id: pool,
                    policy_id: Some(policy),
                    certificate_id: None,
                    strip_prefix: true,
                    websocket: false,
                    force_https: false,
                },
            ],
            pools: vec![PoolSpec {
                id: pool,
                name: "web".into(),
                kind: "static".into(),
                targets: vec![TargetSpec { address: "127.0.0.1:9001".into() }],
                tls: false,
                tls_server_name: None,
                health: HealthSpec::default(),
                timeouts: Timeouts::default(),
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                swarm_service_id: None,
            }],
            policies: vec![PolicySpec {
                id: policy,
                name: "office".into(),
                allow_cidrs: vec!["192.168.0.0/16".parse().unwrap()],
                deny_cidrs: vec![],
                rate_per_sec: Some(5),
                burst: Some(10),
            }],
            certificates: vec![],
        }
    }

    fn req(host: &str, path: &str, ip: &str) -> SimulationRequest {
        SimulationRequest {
            host: host.into(),
            path: path.into(),
            method: "POST".into(),
            source_ip: ip.into(),
            forwarded_for: None,
            scheme: "http".into(),
        }
    }

    #[test]
    fn px05_simulation_explains_route_policy_and_rewrite() {
        let c = compile(&sample()).unwrap();
        let r = simulate(&c, &req("shop.test", "/api/orders?id=1", "192.168.1.5"));
        assert_eq!(r.outcome, "proxy");
        assert_eq!(r.route_id, Some(Uuid::from_u128(101)));
        assert_eq!(r.rewritten_path.as_deref(), Some("/orders?id=1"));
        assert_eq!(r.verification, "predicted");
        let denied = simulate(&c, &req("shop.test", "/api/x", "8.8.8.8"));
        assert_eq!(denied.status, 403);
        let apiary = simulate(&c, &req("shop.test", "/apiary", "8.8.8.8"));
        assert_eq!(apiary.route_id, Some(Uuid::from_u128(100)));
        assert_eq!(simulate(&c, &req("nope.test", "/", "1.1.1.1")).status, 404);
        assert_eq!(simulate(&c, &req("shop.test", "/a/../b", "1.1.1.1")).status, 400);
    }

    #[test]
    fn px05_forged_xff_ignored_in_simulation() {
        let c = compile(&sample()).unwrap();
        let mut r = req("shop.test", "/api/x", "8.8.8.8");
        r.forwarded_for = Some("192.168.1.1".into());
        assert_eq!(simulate(&c, &r).status, 403);
        r.source_ip = "10.9.1.1".into();
        assert_eq!(simulate(&c, &r).status, 200);
    }

    #[test]
    fn px06_invalid_snapshot_rejected() {
        let mut s = sample();
        s.routes[1].prefix = "/".into();
        let issues = compile(&s).unwrap_err();
        assert!(issues.iter().any(|i| i.code == "duplicate_route"));
        let mut s2 = sample();
        s2.routes[0].pool_id = Uuid::from_u128(999);
        assert!(compile(&s2).unwrap_err().iter().any(|i| i.code == "unknown_pool"));
        let mut s3 = sample();
        s3.routes[0].force_https = true;
        assert!(compile(&s3).unwrap_err().iter().any(|i| i.code == "https_without_certificate"));
    }

    #[test]
    fn rollback_digest_semantics() {
        let a = sample();
        let mut b = sample();
        b.revision = 7;
        assert_ne!(a.digest(), b.digest());
        assert_eq!(a.content_digest(), b.content_digest());
    }
}
