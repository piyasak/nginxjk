//! Websites (WS-01): a beginner-friendly view over routes and pools.
//!
//! A *site* is every non-archived route of one host on a gateway. Each path of the
//! site sends requests to a list of servers. The API hides pools: servers are written
//! as `http://10.0.0.5:8080`, `https://app.internal` or `10.0.0.5:8080`, and pools are
//! created, reused or archived behind the scenes. Saving a site only writes drafts; going
//! live uses the normal revision → change → execute path, so production approvals and
//! every other control still apply.
//!
//! Issues carry a stable `code`, a `field` path and `params` so the console can show
//! them in Thai or English; `message` is the English fallback.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rustgate_contracts::snapshot::{parse_target, GatewaySnapshot, HealthSpec, TargetSpec, Timeouts, DEFAULT_MAX_BODY_BYTES};
use rustgate_domain::cert::{expiry_alert_level, san_covers};
use rustgate_domain::host::normalize_route_host;
use rustgate_domain::netpolicy::check_destination;
use rustgate_domain::path::normalize_prefix;
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::pools::{network_warnings, NetworkWarning, Pool, POOL_COLUMNS};
use crate::api::routes::gateway_or_default;
use crate::audit::Audit;
use crate::auth::{authorize, Principal};
use crate::error::{ApiError, ApiResult, FieldError};
use crate::services::compile::{settings_of, GatewayRow};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_sites, apply_site, delete_site)).routes(routes!(get_site)).routes(routes!(check_site))
}

/// Pools the site editor creates are named `site-<host>[-n]`. Only pools with this
/// prefix are archived automatically when a site stops using them.
const POOL_PREFIX: &str = "site-";
/// Days before expiry at which a site's certificate is flagged.
const CERT_WARN_DAYS: i64 = 14;

// ------------------------------------------------------------------ views

#[derive(Serialize, ToSchema, Clone)]
pub struct SiteCertificate {
    pub id: Uuid,
    pub name: String,
    /// `upload` or `acme` (automatic).
    pub source: String,
    pub sans: Vec<String>,
    pub not_after: chrono::DateTime<chrono::Utc>,
    /// Whether one of the certificate names covers the site's host.
    pub covers_host: bool,
    pub expiry_alert_days: Option<u32>,
}

#[derive(Serialize, ToSchema, Clone)]
pub struct SitePath {
    pub route_id: Uuid,
    pub prefix: String,
    pub pool_id: Uuid,
    pub pool_name: String,
    /// `static` (servers listed here) or `swarm` (servers come from a Swarm service).
    pub pool_kind: String,
    /// Servers as `http://host:port` or `https://host:port`. Empty for Swarm pools.
    pub servers: Vec<String>,
    pub strip_prefix: bool,
    pub websocket: bool,
    pub enabled: bool,
    /// Servers the gateway would refuse today, with the network an administrator could approve.
    pub network_warnings: Vec<NetworkWarning>,
}

#[derive(Serialize, ToSchema, Clone)]
pub struct Site {
    pub gateway_id: Uuid,
    pub host: String,
    /// `live`: the active revision serves exactly this; `changed`: live but edited since;
    /// `draft`: never published.
    pub status: String,
    pub https_only: bool,
    pub certificate: Option<SiteCertificate>,
    pub paths: Vec<SitePath>,
    /// Opaque version of the site; send it back as `base_digest` when saving.
    pub digest: String,
}

#[derive(Serialize, ToSchema)]
pub struct SiteList {
    pub gateway_id: Uuid,
    pub environment: String,
    pub sites: Vec<Site>,
    /// Hosts that are still served by the active revision but no longer have drafts:
    /// they stop being served at the next go-live.
    pub pending_removals: Vec<String>,
}

// ------------------------------------------------------------------ input

#[derive(Deserialize, ToSchema, Clone, Default)]
pub struct SitePathInput {
    /// Existing route of the site to update; omit for a new path.
    pub route_id: Option<Uuid>,
    /// Path prefix, `/` for everything.
    pub prefix: String,
    /// Where requests go: `http://10.0.0.5:8080`, `https://app.internal`, `10.0.0.5:8080`.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Use an existing pool (for example a Swarm service) instead of `servers`.
    pub pool_id: Option<Uuid>,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub websocket: bool,
}

#[derive(Deserialize, ToSchema, Clone, Default)]
pub struct SiteInput {
    pub gateway_id: Option<Uuid>,
    /// Domain name, for example `shop.example.com`. A pasted URL is accepted.
    pub host: String,
    /// The site's current host when renaming it; requires `base_digest`.
    pub original_host: Option<String>,
    pub certificate_id: Option<Uuid>,
    /// Redirect plain HTTP to HTTPS (needs a certificate).
    #[serde(default)]
    pub https_only: bool,
    pub paths: Vec<SitePathInput>,
    /// The `digest` from GET; required to change an existing site, absent to create one.
    pub base_digest: Option<String>,
}

#[derive(Serialize, ToSchema, Clone, Debug, PartialEq)]
pub struct SiteIssue {
    pub code: String,
    /// `error` blocks saving. `warning` saves, but going live may need an administrator.
    pub severity: String,
    /// Field path such as `host`, `certificate_id`, `paths[1].servers[0]`.
    pub field: String,
    /// English fallback; the console translates by `code` and `params`.
    pub message: String,
    pub params: BTreeMap<String, String>,
}

impl SiteIssue {
    fn new(severity: &str, code: &str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), severity: severity.into(), field: field.into(), message: message.into(), params: BTreeMap::new() }
    }
    fn error(code: &str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new("error", code, field, message)
    }
    fn warning(code: &str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new("warning", code, field, message)
    }
    fn param(mut self, k: &str, v: impl ToString) -> Self {
        self.params.insert(k.into(), v.to_string());
        self
    }
    fn is_error(&self) -> bool {
        self.severity == "error"
    }
}

#[derive(Serialize, ToSchema)]
pub struct PlannedPath {
    pub prefix: String,
    pub servers: Vec<String>,
    pub pool_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct SiteCheck {
    /// No errors: the site can be saved.
    pub ok: bool,
    /// Normalized host, when valid.
    pub host: Option<String>,
    /// A site with this host already exists on the gateway.
    pub exists: bool,
    pub issues: Vec<SiteIssue>,
    pub paths: Vec<PlannedPath>,
}

#[derive(Serialize, ToSchema, Default)]
pub struct ApplySummary {
    pub routes_created: usize,
    pub routes_updated: usize,
    pub routes_archived: usize,
    pub pools_created: usize,
    pub pools_updated: usize,
    pub pools_archived: usize,
}

#[derive(Serialize, ToSchema)]
pub struct SiteSaved {
    pub site: Site,
    pub summary: ApplySummary,
    /// Warnings that remain (for example servers waiting for network approval).
    pub issues: Vec<SiteIssue>,
}

// ------------------------------------------------------------------ pure planning

/// Parse a server as a beginner may type it. Returns (`host:port`, upstream TLS).
pub(crate) fn parse_server(raw: &str) -> Result<(String, bool), &'static str> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("server_invalid");
    }
    let lower = s.to_ascii_lowercase();
    let (tls, rest, default_port) = if let Some(r) = lower.strip_prefix("https://") {
        (true, r.to_string(), 443)
    } else if let Some(r) = lower.strip_prefix("http://") {
        (false, r.to_string(), 80)
    } else if lower.contains("://") {
        return Err("server_scheme");
    } else {
        (false, lower.clone(), 80)
    };
    let rest = rest.strip_suffix('/').unwrap_or(&rest);
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err("server_has_path");
    }
    if rest.contains('@') || rest.chars().any(char::is_whitespace) {
        return Err("server_invalid");
    }
    if parse_target(rest).is_some() {
        return Ok((rest.to_string(), tls));
    }
    let host = rest.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => Ok((format!("[{v6}]:{default_port}"), tls)),
        Ok(IpAddr::V4(v4)) => Ok((format!("{v4}:{default_port}"), tls)),
        Err(_) if !host.contains(':') && normalize_route_host(host).is_ok() => Ok((format!("{host}:{default_port}"), tls)),
        Err(_) => Err("server_invalid"),
    }
}

pub(crate) fn display_server(address: &str, tls: bool) -> String {
    format!("{}://{address}", if tls { "https" } else { "http" })
}

/// Accept `https://Shop.Example.com/` as `shop.example.com`.
pub(crate) fn clean_host(raw: &str) -> Result<String, &'static str> {
    let mut s = raw.trim().to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(r) = s.strip_prefix(scheme) {
            s = r.to_string();
        }
    }
    let s = s.strip_suffix('/').unwrap_or(&s).to_string();
    if s.contains('/') || s.contains('?') {
        return Err("host_has_path");
    }
    if s.contains(':') {
        return Err("host_has_port");
    }
    normalize_route_host(&s).map_err(|_| "host_invalid")
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Upstream {
    Existing(Uuid),
    Servers { targets: Vec<String>, tls: bool },
}

#[derive(Clone, Debug)]
pub(crate) struct PathPlan {
    pub route_id: Option<Uuid>,
    pub prefix: String,
    pub upstream: Upstream,
    pub strip_prefix: bool,
    pub websocket: bool,
}

/// Validation that needs no database: host, prefixes, servers, HTTPS settings.
pub(crate) fn plan_input(input: &SiteInput) -> (Option<String>, Vec<PathPlan>, Vec<SiteIssue>) {
    let mut issues = vec![];
    let host = match clean_host(&input.host) {
        Ok(h) => Some(h),
        Err(code) => {
            let msg = match code {
                "host_has_path" => "Enter only the domain name, without a path",
                "host_has_port" => "Enter the domain name without a port",
                _ => "This is not a valid domain name",
            };
            issues.push(SiteIssue::error(code, "host", msg).param("value", input.host.trim()));
            None
        }
    };
    if input.paths.is_empty() {
        issues.push(SiteIssue::error("no_paths", "paths", "Add at least one path"));
    }
    if input.https_only && input.certificate_id.is_none() {
        issues.push(SiteIssue::error("https_needs_certificate", "https_only", "HTTPS-only needs a certificate"));
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut seen_routes = HashSet::new();
    let mut plans = vec![];
    for (i, p) in input.paths.iter().enumerate() {
        let field = format!("paths[{i}]");
        if let Some(rid) = p.route_id {
            if !seen_routes.insert(rid) {
                issues.push(SiteIssue::error("path_repeated", format!("{field}.route_id"), "The same path is listed twice"));
            }
        }
        let prefix = match normalize_prefix(&p.prefix) {
            Ok(pr) => Some(pr),
            Err(e) => {
                issues.push(
                    SiteIssue::error("prefix_invalid", format!("{field}.prefix"), format!("Invalid path: {e}"))
                        .param("value", p.prefix.trim()),
                );
                None
            }
        };
        if let Some(pr) = &prefix {
            if let Some(first) = seen.insert(pr.clone(), i) {
                issues.push(
                    SiteIssue::error("prefix_duplicate", format!("{field}.prefix"), format!("The path {pr} is already used"))
                        .param("prefix", pr)
                        .param("other", first + 1),
                );
            }
        }
        let upstream = if let Some(pool) = p.pool_id {
            Some(Upstream::Existing(pool))
        } else {
            let mut targets = vec![];
            let mut schemes = HashSet::new();
            let mut ok = true;
            for (j, s) in p.servers.iter().enumerate() {
                match parse_server(s) {
                    Ok((addr, tls)) => {
                        schemes.insert(tls);
                        if !targets.contains(&addr) {
                            targets.push(addr);
                        }
                    }
                    Err(code) => {
                        ok = false;
                        let msg = match code {
                            "server_has_path" => "Enter the server without a path, for example http://10.0.0.5:8080",
                            "server_scheme" => "Only http:// and https:// servers are supported",
                            _ => "Enter the server as an address and port, for example 10.0.0.5:8080",
                        };
                        issues.push(SiteIssue::error(code, format!("{field}.servers[{j}]"), msg).param("value", s.trim()));
                    }
                }
            }
            if p.servers.is_empty() {
                ok = false;
                issues.push(SiteIssue::error("servers_empty", format!("{field}.servers"), "Add at least one server"));
            }
            if schemes.len() > 1 {
                ok = false;
                issues.push(SiteIssue::error(
                    "servers_mixed_scheme",
                    format!("{field}.servers"),
                    "Servers of one path must all use http:// or all use https://",
                ));
            }
            targets.sort();
            ok.then(|| Upstream::Servers { targets, tls: schemes.contains(&true) })
        };
        if let (Some(prefix), Some(upstream)) = (prefix, upstream) {
            plans.push(PathPlan { route_id: p.route_id, prefix, upstream, strip_prefix: p.strip_prefix, websocket: p.websocket });
        }
    }
    (host, plans, issues)
}

pub(crate) fn site_digest(rows: &[(Uuid, i64)]) -> String {
    let mut sorted: Vec<_> = rows.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut h = Sha256::new();
    for (id, v) in sorted {
        h.update(format!("{id}:{v};"));
    }
    hex::encode(&h.finalize()[..12])
}

// ------------------------------------------------------------------ loading

#[derive(sqlx::FromRow, Clone)]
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
    enabled: bool,
    version: i64,
}

const ROUTE_COLS: &str = "id, host, prefix, pool_id, policy_id, certificate_id, strip_prefix, websocket, force_https, enabled, version";

fn pool_targets(pool: &Pool) -> Vec<String> {
    let mut t: Vec<String> =
        serde_json::from_value::<Vec<TargetSpec>>(pool.targets.clone()).unwrap_or_default().into_iter().map(|t| t.address).collect();
    t.sort();
    t
}

async fn active_snapshot(state: &AppState, gw: &GatewayRow) -> ApiResult<Option<GatewaySnapshot>> {
    let row: Option<(Value,)> = sqlx::query_as("SELECT snapshot FROM revisions WHERE gateway_id = $1 AND number = $2")
        .bind(gw.id)
        .bind(gw.active_revision)
        .fetch_optional(&state.db)
        .await?;
    Ok(row.and_then(|(v,)| serde_json::from_value(v).ok()))
}

fn live_status(
    routes: &[RouteRow],
    pools: &HashMap<Uuid, Pool>,
    cert_versions: &HashMap<Uuid, i64>,
    host: &str,
    snap: Option<&GatewaySnapshot>,
) -> String {
    let Some(snap) = snap else { return "draft".into() };
    let live: Vec<_> = snap.routes.iter().filter(|r| r.host == host).collect();
    if live.is_empty() {
        return "draft".into();
    }
    let enabled: Vec<_> = routes.iter().filter(|r| r.enabled).collect();
    let same = enabled.len() == live.len()
        && enabled.iter().all(|r| {
            let Some(l) = live.iter().find(|l| l.id == r.id) else { return false };
            let pool_same = match (pools.get(&r.pool_id), snap.pools.iter().find(|p| p.id == r.pool_id)) {
                (Some(d), Some(s)) if d.kind == "static" => {
                    let mut st: Vec<String> = s.targets.iter().map(|t| t.address.clone()).collect();
                    st.sort();
                    st == pool_targets(d) && s.tls == d.tls
                }
                (Some(_), Some(_)) => true,
                _ => false,
            };
            pool_same
                && l.prefix == r.prefix
                && l.pool_id == r.pool_id
                && l.policy_id == r.policy_id
                && l.certificate_id == r.certificate_id
                // a rotated or renewed certificate is waiting to go live
                && r.certificate_id.is_none_or(|c| snap.certificates.iter().find(|x| x.id == c).map(|x| x.version) == cert_versions.get(&c).copied())
                && l.strip_prefix == r.strip_prefix
                && l.websocket == r.websocket
                && l.force_https == r.force_https
        });
    if same { "live" } else { "changed" }.into()
}

async fn load_sites(state: &AppState, gw: &GatewayRow, only_host: Option<&str>) -> ApiResult<(Vec<Site>, Vec<String>)> {
    let routes: Vec<RouteRow> = sqlx::query_as(&format!(
        "SELECT {ROUTE_COLS} FROM routes WHERE gateway_id = $1 AND archived_at IS NULL AND ($2::text IS NULL OR host = $2) ORDER BY host, prefix"
    ))
    .bind(gw.id)
    .bind(only_host)
    .fetch_all(&state.db)
    .await?;
    let pool_ids: Vec<Uuid> = routes.iter().map(|r| r.pool_id).collect::<HashSet<_>>().into_iter().collect();
    let pools: HashMap<Uuid, Pool> = sqlx::query_as::<_, Pool>(&format!("SELECT {POOL_COLUMNS} FROM pools WHERE id = ANY($1)"))
        .bind(&pool_ids)
        .fetch_all(&state.db)
        .await?
        .into_iter()
        .map(|p| (p.id, p))
        .collect();
    let cert_ids: Vec<Uuid> = routes.iter().filter_map(|r| r.certificate_id).collect::<HashSet<_>>().into_iter().collect();
    let certs: HashMap<Uuid, (String, Vec<String>, chrono::DateTime<chrono::Utc>, i64, String)> =
        sqlx::query_as::<_, (Uuid, String, Vec<String>, chrono::DateTime<chrono::Utc>, i64, String)>(
            "SELECT c.id, c.name, v.sans, v.not_after, v.version, c.source FROM certificates c
             JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version WHERE c.id = ANY($1)",
        )
        .bind(&cert_ids)
        .fetch_all(&state.db)
        .await?
        .into_iter()
        .map(|(id, n, s, a, v, src)| (id, (n, s, a, v, src)))
        .collect();
    let cert_versions: HashMap<Uuid, i64> = certs.iter().map(|(id, c)| (*id, c.3)).collect();
    let snap = active_snapshot(state, gw).await?;
    let settings = settings_of(gw);
    let now = state.clock.now();

    let mut by_host: BTreeMap<String, Vec<RouteRow>> = BTreeMap::new();
    for r in routes {
        by_host.entry(r.host.clone()).or_default().push(r);
    }
    let mut sites = vec![];
    for (host, rs) in &by_host {
        let mut versions: Vec<(Uuid, i64)> = rs.iter().map(|r| (r.id, r.version)).collect();
        versions.extend(rs.iter().filter_map(|r| pools.get(&r.pool_id)).map(|p| (p.id, p.version)));
        let certificate = rs.iter().find_map(|r| r.certificate_id).and_then(|id| {
            certs.get(&id).map(|(name, sans, not_after, _, source)| SiteCertificate {
                id,
                name: name.clone(),
                source: source.clone(),
                sans: sans.clone(),
                not_after: *not_after,
                covers_host: sans.iter().any(|s| san_covers(s, host)),
                expiry_alert_days: expiry_alert_level(*not_after, now),
            })
        });
        let paths = rs
            .iter()
            .map(|r| {
                let pool = pools.get(&r.pool_id);
                SitePath {
                    route_id: r.id,
                    prefix: r.prefix.clone(),
                    pool_id: r.pool_id,
                    pool_name: pool.map(|p| p.name.clone()).unwrap_or_default(),
                    pool_kind: pool.map(|p| p.kind.clone()).unwrap_or_default(),
                    servers: pool
                        .filter(|p| p.kind == "static")
                        .map(|p| pool_targets(p).iter().map(|t| display_server(t, p.tls)).collect())
                        .unwrap_or_default(),
                    strip_prefix: r.strip_prefix,
                    websocket: r.websocket,
                    enabled: r.enabled,
                    network_warnings: pool.map(|p| network_warnings(p, &settings)).unwrap_or_default(),
                }
            })
            .collect();
        sites.push(Site {
            gateway_id: gw.id,
            host: host.clone(),
            status: live_status(rs, &pools, &cert_versions, host, snap.as_ref()),
            https_only: rs.iter().all(|r| r.force_https),
            certificate,
            paths,
            digest: site_digest(&versions),
        });
    }
    let mut removals: Vec<String> = snap
        .map(|s| s.routes.into_iter().map(|r| r.host).filter(|h| !by_host.contains_key(h)).collect::<HashSet<_>>().into_iter().collect())
        .unwrap_or_default();
    if only_host.is_some() {
        removals.clear();
    }
    removals.sort();
    Ok((sites, removals))
}

// ------------------------------------------------------------------ checks with the database

struct Checked {
    host: Option<String>,
    /// Host whose routes are edited (None when creating).
    editing: Option<String>,
    exists: bool,
    plans: Vec<PathPlan>,
    issues: Vec<SiteIssue>,
}

async fn check(state: &AppState, gw: &GatewayRow, input: &SiteInput) -> ApiResult<Checked> {
    let (host, plans, mut issues) = plan_input(input);
    let editing = if input.base_digest.is_some() {
        match &input.original_host {
            Some(o) => match clean_host(o) {
                Ok(o) => Some(o),
                Err(_) => {
                    issues.push(SiteIssue::error("host_invalid", "original_host", "Unknown site"));
                    None
                }
            },
            None => host.clone(),
        }
    } else {
        if input.original_host.is_some() {
            issues.push(SiteIssue::error("digest_required", "base_digest", "Reload the site before renaming it"));
        }
        None
    };
    let mut exists = false;
    if let Some(h) = &host {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM routes WHERE gateway_id = $1 AND host = $2 AND archived_at IS NULL")
            .bind(gw.id)
            .bind(h)
            .fetch_one(&state.db)
            .await?;
        exists = n > 0;
        if exists && editing.as_deref() != Some(h.as_str()) {
            issues.push(
                SiteIssue::error("site_exists", "host", format!("A website for {h} already exists; open it to change it")).param("host", h),
            );
        }
    }
    // Route ids must belong to the site being edited.
    let site_routes: HashSet<Uuid> = match &editing {
        Some(e) => sqlx::query_as::<_, (Uuid,)>("SELECT id FROM routes WHERE gateway_id = $1 AND host = $2 AND archived_at IS NULL")
            .bind(gw.id)
            .bind(e)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .map(|r| r.0)
            .collect(),
        None => HashSet::new(),
    };
    for (i, p) in input.paths.iter().enumerate() {
        if let Some(rid) = p.route_id {
            if !site_routes.contains(&rid) {
                issues.push(SiteIssue::error(
                    "path_unknown",
                    format!("paths[{i}].route_id"),
                    "This path no longer exists; reload the site",
                ));
            }
        }
        if let Some(pid) = p.pool_id {
            let ok: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM pools WHERE id = $1 AND gateway_id = $2 AND archived_at IS NULL")
                .bind(pid)
                .bind(gw.id)
                .fetch_optional(&state.db)
                .await?;
            if ok.is_none() {
                issues.push(SiteIssue::error("pool_unknown", format!("paths[{i}].pool_id"), "Unknown server group"));
            }
        }
    }
    // Certificate: must exist, cover the host and still be valid.
    if let Some(cid) = input.certificate_id {
        let row: Option<(Vec<String>, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT v.sans, v.not_after FROM certificates c JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version
             WHERE c.id = $1 AND c.gateway_id = $2 AND c.archived_at IS NULL",
        )
        .bind(cid)
        .bind(gw.id)
        .fetch_optional(&state.db)
        .await?;
        match row {
            None => issues.push(SiteIssue::error("certificate_unknown", "certificate_id", "Unknown certificate")),
            Some((sans, not_after)) => {
                if let Some(h) = &host {
                    if !sans.iter().any(|s| san_covers(s, h)) {
                        issues.push(
                            SiteIssue::error("certificate_wrong_host", "certificate_id", format!("The certificate is not valid for {h}"))
                                .param("host", h)
                                .param("names", sans.join(", ")),
                        );
                    }
                }
                let now = state.clock.now();
                if not_after <= now {
                    issues.push(SiteIssue::error("certificate_expired", "certificate_id", "The certificate has expired"));
                } else if not_after - now < chrono::Duration::days(CERT_WARN_DAYS) {
                    issues.push(
                        SiteIssue::warning("certificate_expiring", "certificate_id", "The certificate expires soon")
                            .param("days", (not_after - now).num_days()),
                    );
                }
            }
        }
    }
    // Servers given as IP addresses must be in an approved network.
    let settings = settings_of(gw);
    for (i, p) in input.paths.iter().enumerate() {
        if p.pool_id.is_some() {
            continue;
        }
        for (j, s) in p.servers.iter().enumerate() {
            let Ok((addr, _)) = parse_server(s) else { continue };
            let Some((h, _)) = parse_target(&addr) else { continue };
            let Ok(ip) = h.parse::<IpAddr>() else { continue };
            if let Err(e) = check_destination(ip, &settings.approved_networks, &settings.management_networks) {
                let field = format!("paths[{i}].servers[{j}]");
                if e.approvable() {
                    let net = if ip.is_ipv4() { format!("{ip}/32") } else { format!("{ip}/128") };
                    issues.push(
                        SiteIssue::warning(
                            "server_needs_approval",
                            field,
                            format!("{ip} is not in an approved network yet; an administrator must approve {net} before going live"),
                        )
                        .param("address", ip)
                        .param("network", net),
                    );
                } else {
                    issues.push(
                        SiteIssue::error("server_forbidden", field, format!("The gateway never sends traffic to {ip}: {e}"))
                            .param("address", ip)
                            .param("reason", e),
                    );
                }
            }
        }
    }
    Ok(Checked { host, editing, exists, plans, issues })
}

fn invalid(issues: &[SiteIssue]) -> ApiError {
    let errors: Vec<FieldError> =
        issues.iter().filter(|i| i.is_error()).map(|i| FieldError { field: i.field.clone(), message: i.message.clone() }).collect();
    let mut e = ApiError::invalid_many(errors);
    e.code = "site_invalid".into();
    e.message = "The website has problems to fix".into();
    e.with_details(json!({ "issues": issues }))
}

// ------------------------------------------------------------------ handlers

#[derive(Deserialize, utoipa::IntoParams)]
pub struct SiteQuery {
    pub gateway_id: Option<Uuid>,
}

#[utoipa::path(get, path = "/api/v1/sites", tag = "sites", params(SiteQuery), responses((status = 200, body = SiteList)))]
pub async fn list_sites(State(state): State<AppState>, p: Principal, Query(q): Query<SiteQuery>) -> ApiResult<Json<SiteList>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "sites.list", "site", None).await?;
    let (sites, pending_removals) = load_sites(&state, &gw, None).await?;
    Ok(Json(SiteList { gateway_id: gw.id, environment: gw.environment.clone(), sites, pending_removals }))
}

#[utoipa::path(get, path = "/api/v1/sites/{host}", tag = "sites", params(("host" = String, Path), SiteQuery),
    responses((status = 200, body = Site), (status = 404, body = crate::error::ErrorBody)))]
pub async fn get_site(
    State(state): State<AppState>,
    p: Principal,
    Path(host): Path<String>,
    Query(q): Query<SiteQuery>,
) -> ApiResult<Json<Site>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "sites.get", "site", Some(host.clone())).await?;
    let host = clean_host(&host).map_err(|_| ApiError::not_found("site"))?;
    let (mut sites, _) = load_sites(&state, &gw, Some(&host)).await?;
    sites.pop().map(Json).ok_or_else(|| ApiError::not_found("site"))
}

#[utoipa::path(post, path = "/api/v1/sites/check", tag = "sites", request_body = SiteInput, responses((status = 200, body = SiteCheck)))]
pub async fn check_site(State(state): State<AppState>, p: Principal, Json(input): Json<SiteInput>) -> ApiResult<Json<SiteCheck>> {
    let gw = gateway_or_default(&state, input.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "sites.check", "site", None).await?;
    // Read-only: no drafts are written and no server is contacted.
    let c = check(&state, &gw, &input).await?;
    let paths = c
        .plans
        .iter()
        .map(|pl| match &pl.upstream {
            Upstream::Existing(id) => PlannedPath { prefix: pl.prefix.clone(), servers: vec![], pool_id: Some(*id) },
            Upstream::Servers { targets, tls } => {
                PlannedPath { prefix: pl.prefix.clone(), servers: targets.iter().map(|t| display_server(t, *tls)).collect(), pool_id: None }
            }
        })
        .collect();
    Ok(Json(SiteCheck { ok: !c.issues.iter().any(SiteIssue::is_error), host: c.host, exists: c.exists, issues: c.issues, paths }))
}

fn pool_base_name(host: &str) -> String {
    let h: String = host.chars().take(80).collect();
    format!("{POOL_PREFIX}{h}")
}

async fn next_pool_name(tx: &mut sqlx::PgConnection, gw: Uuid, host: &str, taken: &mut HashSet<String>) -> ApiResult<String> {
    let base = pool_base_name(host);
    let existing: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM pools WHERE gateway_id = $1 AND archived_at IS NULL AND (name = $2 OR starts_with(name, $2 || '-'))",
    )
    .bind(gw)
    .bind(&base)
    .fetch_all(&mut *tx)
    .await?;
    taken.extend(existing.into_iter().map(|r| r.0));
    let name =
        std::iter::once(base.clone()).chain((2..).map(|n| format!("{base}-{n}"))).find(|n| !taken.contains(n)).expect("unbounded iterator");
    taken.insert(name.clone());
    Ok(name)
}

fn unique_violation<T>(r: Result<T, sqlx::Error>, host: &str) -> ApiResult<T> {
    match r {
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23505") => {
            Err(ApiError::conflict("duplicate_route", format!("Another route already uses a path of {host}; reload and try again")))
        }
        other => Ok(other?),
    }
}

/// Lock the site's routes and pools and return them with the current digest.
async fn lock_site(tx: &mut sqlx::PgConnection, gw: Uuid, host: &str) -> ApiResult<(Vec<RouteRow>, HashMap<Uuid, Pool>, String)> {
    let routes: Vec<RouteRow> = sqlx::query_as(&format!(
        "SELECT {ROUTE_COLS} FROM routes WHERE gateway_id = $1 AND host = $2 AND archived_at IS NULL ORDER BY prefix FOR UPDATE"
    ))
    .bind(gw)
    .bind(host)
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = routes.iter().map(|r| r.pool_id).collect::<HashSet<_>>().into_iter().collect();
    let pools: HashMap<Uuid, Pool> = sqlx::query_as::<_, Pool>(&format!("SELECT {POOL_COLUMNS} FROM pools WHERE id = ANY($1) FOR UPDATE"))
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|p| (p.id, p))
        .collect();
    let mut versions: Vec<(Uuid, i64)> = routes.iter().map(|r| (r.id, r.version)).collect();
    versions.extend(routes.iter().filter_map(|r| pools.get(&r.pool_id)).map(|p| (p.id, p.version)));
    let digest = site_digest(&versions);
    Ok((routes, pools, digest))
}

/// Archive `site-*` pools in `candidates` that no active route uses any more.
async fn archive_orphans(tx: &mut sqlx::PgConnection, candidates: &[&Pool]) -> ApiResult<Vec<Uuid>> {
    let mut archived = vec![];
    for pool in candidates {
        if !pool.name.starts_with(POOL_PREFIX) {
            continue;
        }
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM routes WHERE pool_id = $1 AND archived_at IS NULL")
            .bind(pool.id)
            .fetch_one(&mut *tx)
            .await?;
        if n == 0 {
            sqlx::query(
                "UPDATE pools SET archived_at = now(), version = version + 1, updated_at = now() WHERE id = $1 AND archived_at IS NULL",
            )
            .bind(pool.id)
            .execute(&mut *tx)
            .await?;
            archived.push(pool.id);
        }
    }
    Ok(archived)
}

#[utoipa::path(put, path = "/api/v1/sites", tag = "sites", request_body = SiteInput,
    responses((status = 200, body = SiteSaved), (status = 409, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn apply_site(State(state): State<AppState>, p: Principal, Json(input): Json<SiteInput>) -> ApiResult<Json<SiteSaved>> {
    let gw = gateway_or_default(&state, input.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "sites.apply", "site", Some(input.host.clone()))
        .await?;
    let c = check(&state, &gw, &input).await?;
    if c.issues.iter().any(SiteIssue::is_error) {
        return Err(invalid(&c.issues));
    }
    let host = c.host.clone().expect("valid host when there are no errors");
    let edit_host = c.editing.clone().unwrap_or_else(|| host.clone());

    let mut tx = state.db.begin().await?;
    let (current, pools, digest) = lock_site(&mut tx, gw.id, &edit_host).await?;
    match &input.base_digest {
        None if !current.is_empty() => {
            return Err(ApiError::conflict("site_exists", format!("A website for {host} already exists; open it to change it")))
        }
        Some(d) if *d != digest || current.is_empty() => {
            return Err(ApiError::conflict("site_changed", "Someone else changed this website; reload it and try again")
                .with_details(json!({"current_digest": digest})))
        }
        _ => {}
    }
    let current_by_id: HashMap<Uuid, &RouteRow> = current.iter().map(|r| (r.id, r)).collect();
    let site_route_ids: Vec<Uuid> = current.iter().map(|r| r.id).collect();
    // Pools used only by this site may be edited in place.
    let shared: HashSet<Uuid> = sqlx::query_as::<_, (Uuid,)>(
        "SELECT DISTINCT pool_id FROM routes WHERE pool_id = ANY($1) AND archived_at IS NULL AND NOT (id = ANY($2))",
    )
    .bind(pools.keys().copied().collect::<Vec<_>>())
    .bind(&site_route_ids)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| r.0)
    .collect();

    let mut summary = ApplySummary::default();
    let mut audit_pools: Vec<Value> = vec![];
    let mut pool_for: Vec<Option<Uuid>> = vec![None; c.plans.len()];
    let mut by_servers: HashMap<(Vec<String>, bool), Uuid> = HashMap::new();
    let mut claimed: HashSet<Uuid> = HashSet::new();
    // Pass 1: existing pools and paths whose servers did not change keep their pool.
    for (i, pl) in c.plans.iter().enumerate() {
        match &pl.upstream {
            Upstream::Existing(id) => pool_for[i] = Some(*id),
            Upstream::Servers { targets, tls } => {
                let Some(pool) = pl.route_id.and_then(|r| current_by_id.get(&r)).and_then(|r| pools.get(&r.pool_id)) else { continue };
                if pool.kind == "static" && pool_targets(pool) == *targets && pool.tls == *tls {
                    pool_for[i] = Some(pool.id);
                    claimed.insert(pool.id);
                    by_servers.insert((targets.clone(), *tls), pool.id);
                }
            }
        }
    }
    // Pass 2: reuse a pool with the same servers, edit an exclusive pool, or create one.
    let mut taken_names = HashSet::new();
    for (i, pl) in c.plans.iter().enumerate() {
        if pool_for[i].is_some() {
            continue;
        }
        let Upstream::Servers { targets, tls } = &pl.upstream else { continue };
        if let Some(id) = by_servers.get(&(targets.clone(), *tls)) {
            pool_for[i] = Some(*id);
            continue;
        }
        let own = pl
            .route_id
            .and_then(|r| current_by_id.get(&r))
            .and_then(|r| pools.get(&r.pool_id))
            .filter(|pool| pool.kind == "static" && !shared.contains(&pool.id) && !claimed.contains(&pool.id));
        let specs: Vec<TargetSpec> = targets.iter().map(|t| TargetSpec { address: t.clone() }).collect();
        let id = if let Some(pool) = own {
            sqlx::query("UPDATE pools SET targets = $2, tls = $3, version = version + 1, updated_at = now() WHERE id = $1")
                .bind(pool.id)
                .bind(json!(specs))
                .bind(*tls)
                .execute(&mut *tx)
                .await?;
            summary.pools_updated += 1;
            audit_pools.push(json!({"id": pool.id, "name": pool.name, "action": "update", "targets": targets, "tls": tls}));
            pool.id
        } else {
            let id = Uuid::new_v4();
            let name = next_pool_name(&mut tx, gw.id, &host, &mut taken_names).await?;
            sqlx::query(
                "INSERT INTO pools (id, gateway_id, name, kind, targets, tls, health, timeouts, max_body_bytes)
                 VALUES ($1,$2,$3,'static',$4,$5,$6,$7,$8)",
            )
            .bind(id)
            .bind(gw.id)
            .bind(&name)
            .bind(json!(specs))
            .bind(*tls)
            .bind(json!(HealthSpec::default()))
            .bind(json!(Timeouts::default()))
            .bind(DEFAULT_MAX_BODY_BYTES as i64)
            .execute(&mut *tx)
            .await?;
            summary.pools_created += 1;
            audit_pools.push(json!({"id": id, "name": name, "action": "create", "targets": targets, "tls": tls}));
            id
        };
        claimed.insert(id);
        by_servers.insert((targets.clone(), *tls), id);
        pool_for[i] = Some(id);
    }

    // Routes: archive removed paths, then update kept ones (via a temporary prefix so
    // swapping two paths does not trip the unique index), then insert new ones.
    let kept: HashSet<Uuid> = c.plans.iter().filter_map(|pl| pl.route_id).collect();
    let mut archived_routes = vec![];
    for r in &current {
        if !kept.contains(&r.id) {
            sqlx::query("UPDATE routes SET archived_at = now(), version = version + 1, updated_at = now() WHERE id = $1")
                .bind(r.id)
                .execute(&mut *tx)
                .await?;
            archived_routes.push(r.id);
        }
    }
    summary.routes_archived = archived_routes.len();
    for pl in &c.plans {
        let Some(r) = pl.route_id.and_then(|id| current_by_id.get(&id)) else { continue };
        if r.host != host || r.prefix != pl.prefix {
            sqlx::query("UPDATE routes SET prefix = $2 WHERE id = $1")
                .bind(r.id)
                .bind(format!("/__rustgate_moving/{}", r.id))
                .execute(&mut *tx)
                .await?;
        }
    }
    let mut route_ids = vec![];
    for (i, pl) in c.plans.iter().enumerate() {
        let pool_id = pool_for[i].expect("every path has a pool");
        match pl.route_id.and_then(|id| current_by_id.get(&id)) {
            Some(r) => {
                let res = sqlx::query(
                    "UPDATE routes SET host = $2, prefix = $3, pool_id = $4, certificate_id = $5, strip_prefix = $6, websocket = $7,
                       force_https = $8, enabled = true, version = version + 1, updated_at = now() WHERE id = $1",
                )
                .bind(r.id)
                .bind(&host)
                .bind(&pl.prefix)
                .bind(pool_id)
                .bind(input.certificate_id)
                .bind(pl.strip_prefix)
                .bind(pl.websocket)
                .bind(input.https_only)
                .execute(&mut *tx)
                .await;
                unique_violation(res, &host)?;
                summary.routes_updated += 1;
                route_ids.push(r.id);
            }
            None => {
                let id = Uuid::new_v4();
                let res = sqlx::query(
                    "INSERT INTO routes (id, gateway_id, host, prefix, pool_id, certificate_id, strip_prefix, websocket, force_https, created_by)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                )
                .bind(id)
                .bind(gw.id)
                .bind(&host)
                .bind(&pl.prefix)
                .bind(pool_id)
                .bind(input.certificate_id)
                .bind(pl.strip_prefix)
                .bind(pl.websocket)
                .bind(input.https_only)
                .bind(p.user_id)
                .execute(&mut *tx)
                .await;
                unique_violation(res, &host)?;
                summary.routes_created += 1;
                route_ids.push(id);
            }
        }
    }
    let old_pools: Vec<&Pool> = pools.values().collect();
    let archived_pools = archive_orphans(&mut tx, &old_pools).await?;
    summary.pools_archived = archived_pools.len();
    Audit::new("sites.apply", "site", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(&host)
        .details(json!({
            "host": host,
            "original_host": c.editing,
            "base_digest": input.base_digest,
            "https_only": input.https_only,
            "certificate_id": input.certificate_id,
            "routes": route_ids,
            "archived_routes": archived_routes,
            "pools": audit_pools,
            "archived_pools": archived_pools,
        }))
        .scope(json!({"gateway_id": gw.id}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("routes", None);
    state.publish("pools", None);
    let (mut sites, _) = load_sites(&state, &gw, Some(&host)).await?;
    let site = sites.pop().ok_or_else(ApiError::internal)?;
    let issues = c.issues.into_iter().filter(|i| !i.is_error()).collect();
    Ok(Json(SiteSaved { site, summary, issues }))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct DeleteSiteQuery {
    pub gateway_id: Option<Uuid>,
    pub host: String,
    /// The site's `digest` from GET.
    pub digest: String,
}

#[utoipa::path(delete, path = "/api/v1/sites", tag = "sites", params(DeleteSiteQuery),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn delete_site(State(state): State<AppState>, p: Principal, Query(q): Query<DeleteSiteQuery>) -> ApiResult<Response> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "sites.delete", "site", Some(q.host.clone())).await?;
    let host = clean_host(&q.host).map_err(|_| ApiError::not_found("site"))?;
    let mut tx = state.db.begin().await?;
    let (current, pools, digest) = lock_site(&mut tx, gw.id, &host).await?;
    if current.is_empty() {
        return Err(ApiError::not_found("site"));
    }
    if digest != q.digest {
        return Err(ApiError::conflict("site_changed", "Someone else changed this website; reload it and try again")
            .with_details(json!({"current_digest": digest})));
    }
    let ids: Vec<Uuid> = current.iter().map(|r| r.id).collect();
    sqlx::query("UPDATE routes SET archived_at = now(), version = version + 1, updated_at = now() WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    let old_pools: Vec<&Pool> = pools.values().collect();
    let archived_pools = archive_orphans(&mut tx, &old_pools).await?;
    Audit::new("sites.delete", "site", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(&host)
        .details(json!({"host": host, "archived_routes": ids, "archived_pools": archived_pools}))
        .scope(json!({"gateway_id": gw.id}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("routes", None);
    state.publish("pools", None);
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(issues: &[SiteIssue]) -> Vec<&str> {
        issues.iter().map(|i| i.code.as_str()).collect()
    }

    #[test]
    fn ws01_servers_accept_beginner_forms() {
        assert_eq!(parse_server("10.0.0.5:8080"), Ok(("10.0.0.5:8080".into(), false)));
        assert_eq!(parse_server(" http://10.0.0.5:8080/ "), Ok(("10.0.0.5:8080".into(), false)));
        assert_eq!(parse_server("HTTPS://App.Internal"), Ok(("app.internal:443".into(), true)));
        assert_eq!(parse_server("http://app.internal"), Ok(("app.internal:80".into(), false)));
        assert_eq!(parse_server("10.0.0.5"), Ok(("10.0.0.5:80".into(), false)));
        assert_eq!(parse_server("[::1]:9000"), Ok(("[::1]:9000".into(), false)));
        assert_eq!(parse_server("::1"), Ok(("[::1]:80".into(), false)));
        assert_eq!(parse_server("http://10.0.0.5:8080/api"), Err("server_has_path"));
        assert_eq!(parse_server("ftp://x:21"), Err("server_scheme"));
        assert_eq!(parse_server("http://user:pw@10.0.0.5"), Err("server_invalid"));
        assert_eq!(parse_server("10.0.0.5:99999"), Err("server_invalid"));
        assert_eq!(parse_server(""), Err("server_invalid"));
        assert_eq!(display_server("10.0.0.5:8080", true), "https://10.0.0.5:8080");
    }

    #[test]
    fn ws01_host_accepts_pasted_urls() {
        assert_eq!(clean_host("https://Shop.Example.com/"), Ok("shop.example.com".into()));
        assert_eq!(clean_host("shop.example.com."), Ok("shop.example.com".into()));
        assert_eq!(clean_host("shop.example.com/cart"), Err("host_has_path"));
        assert_eq!(clean_host("shop.example.com:8443"), Err("host_has_port"));
        assert_eq!(clean_host("not a host"), Err("host_invalid"));
    }

    #[test]
    fn ws01_plan_reports_coded_issues_with_field_paths() {
        let input = SiteInput {
            host: "shop.example.com".into(),
            https_only: true,
            paths: vec![
                SitePathInput {
                    prefix: "/api/".into(),
                    servers: vec!["http://10.0.0.5:8080".into(), "10.0.0.5:8080".into()],
                    ..Default::default()
                },
                SitePathInput { prefix: "/api".into(), servers: vec!["http://a:1".into(), "https://b:2".into()], ..Default::default() },
                SitePathInput { prefix: "/x".into(), servers: vec![], ..Default::default() },
                SitePathInput { prefix: "/y".into(), servers: vec!["http://10.0.0.9/app".into()], ..Default::default() },
            ],
            ..Default::default()
        };
        let (host, plans, issues) = plan_input(&input);
        assert_eq!(host.as_deref(), Some("shop.example.com"));
        assert_eq!(
            codes(&issues),
            vec!["https_needs_certificate", "prefix_duplicate", "servers_mixed_scheme", "servers_empty", "server_has_path"]
        );
        assert_eq!(issues[1].field, "paths[1].prefix");
        assert_eq!(issues[1].params["other"], "1");
        assert_eq!(issues[4].field, "paths[3].servers[0]");
        // only the first path is usable; its duplicate servers collapse and the prefix is normalized
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].prefix, "/api");
        assert_eq!(plans[0].upstream, Upstream::Servers { targets: vec!["10.0.0.5:8080".into()], tls: false });
        assert!(issues.iter().all(|i| i.is_error()));
    }

    #[test]
    fn ws01_empty_site_and_bad_host() {
        let (host, plans, issues) = plan_input(&SiteInput { host: "https://x.example/a".into(), ..Default::default() });
        assert!(host.is_none() && plans.is_empty());
        assert_eq!(codes(&issues), vec!["host_has_path", "no_paths"]);
    }

    #[test]
    fn ws01_digest_ignores_order_and_tracks_versions() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert_eq!(site_digest(&[(a, 1), (b, 2)]), site_digest(&[(b, 2), (a, 1)]));
        assert_ne!(site_digest(&[(a, 1), (b, 2)]), site_digest(&[(a, 2), (b, 2)]));
    }
}
