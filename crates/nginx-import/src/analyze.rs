//! Turn a parsed nginx configuration into an import plan: one mapping per
//! (server name × location) from inbound request to outbound pool, plus the TLS
//! settings and every other directive with what happens to it in RustGate.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;
use rustgate_contracts::snapshot::{
    parse_target, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_RESPONSE_HEADER_TIMEOUT_MS, DEFAULT_UPGRADE_IDLE_TIMEOUT_MS,
};
use rustgate_domain::host::normalize_route_host;
use rustgate_domain::path::normalize_prefix;
use rustgate_domain::redact::{is_secret_key, redact_text, REDACTED};
use serde::Serialize;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::parse::{parse, Directive, Limits, ParseError};

const MAX_BODY_CAP: u64 = 1024 * 1024 * 1024;

/// What happens to a directive in RustGate.
#[derive(Debug, Clone, Copy, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Carried over with the same behaviour.
    Migrated,
    /// Carried over, but behaviour differs; read the message.
    Approximated,
    /// RustGate does this itself; nothing to configure.
    Automatic,
    /// Dropped: RustGate has no equivalent.
    NotMigrated,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Creates a draft that behaves like the nginx location.
    Ready,
    /// Creates a draft; review the warnings first.
    Attention,
    /// Can't be imported as it stands.
    Blocked,
}

/// One directive and its fate.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Setting {
    pub directive: String,
    /// Arguments as written, with secret values redacted.
    pub value: String,
    pub line: u32,
    pub effect: Effect,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Inbound {
    /// `http`, `https` or `http+https`.
    pub scheme: String,
    pub ports: Vec<u16>,
    /// server_name entry as written.
    pub server_name: String,
    /// location argument as written, e.g. `/api/` or `= /health`.
    pub location: String,
    /// `prefix`, `exact`, `regex` or `named`.
    pub match_kind: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RouteDraft {
    pub host: Option<String>,
    pub prefix: Option<String>,
    pub strip_prefix: bool,
    pub websocket: bool,
    pub force_https: bool,
    /// Name of the pool in `ImportPlan.pools`.
    pub pool: Option<String>,
    /// Name of the policy in `ImportPlan.policies`.
    pub policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Outbound {
    /// proxy_pass argument as written.
    pub proxy_pass: String,
    pub scheme: String,
    /// nginx upstream block name, when proxy_pass names one.
    pub upstream: Option<String>,
    pub targets: Vec<String>,
    /// URI part of proxy_pass, if any.
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TlsInfo {
    pub certificate_path: Option<String>,
    pub key_path: Option<String>,
    pub protocols: Vec<String>,
    /// Filled by the controller when an existing certificate covers the host.
    pub certificate_id: Option<String>,
    pub certificate_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Mapping {
    /// Stable key: `server line:location line:host`.
    pub key: String,
    pub server_line: u32,
    pub line: u32,
    pub inbound: Inbound,
    pub route: RouteDraft,
    pub outbound: Option<Outbound>,
    pub tls: Option<TlsInfo>,
    pub settings: Vec<Setting>,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub status: Status,
}

impl Mapping {
    /// Recompute `status` after blockers or warnings change.
    pub fn finalize(&mut self) {
        self.status = if !self.blockers.is_empty() {
            Status::Blocked
        } else if !self.warnings.is_empty() {
            Status::Attention
        } else {
            Status::Ready
        };
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Listen {
    pub raw: String,
    pub port: u16,
    pub ssl: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerPlan {
    pub line: u32,
    pub names: Vec<String>,
    pub listen: Vec<Listen>,
    /// `proxy`, `redirect` (HTTP to HTTPS) or `other`.
    pub role: String,
    /// Server-level directives that are not inherited by locations.
    pub settings: Vec<Setting>,
    pub mappings: Vec<Mapping>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PoolPlan {
    pub name: String,
    /// `upstream <name>` or `proxy_pass`.
    pub source: String,
    pub line: u32,
    pub targets: Vec<String>,
    pub tls: bool,
    pub tls_server_name: Option<String>,
    pub connect_ms: u64,
    pub response_header_ms: u64,
    pub upgrade_idle_ms: u64,
    pub max_body_bytes: Option<u64>,
    /// Upstream-block directives and what happens to them.
    pub settings: Vec<Setting>,
    pub used_by: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PolicyPlan {
    pub name: String,
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub rate_per_sec: Option<i32>,
    pub burst: Option<i32>,
    pub used_by: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct Summary {
    pub servers: usize,
    pub mappings: usize,
    pub ready: usize,
    pub attention: usize,
    pub blocked: usize,
    pub pools: usize,
    pub policies: usize,
    pub https_mappings: usize,
    pub not_migrated: usize,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ImportPlan {
    /// SHA-256 of the uploaded text, so an apply can be tied to what was reviewed.
    pub digest: String,
    pub summary: Summary,
    pub servers: Vec<ServerPlan>,
    pub pools: Vec<PoolPlan>,
    pub policies: Vec<PolicyPlan>,
    /// Main, events and http-level directives outside server blocks.
    pub global: Vec<Setting>,
}

impl ImportPlan {
    pub fn mappings(&self) -> impl Iterator<Item = &Mapping> {
        self.servers.iter().flat_map(|s| s.mappings.iter())
    }

    pub fn mappings_mut(&mut self) -> impl Iterator<Item = &mut Mapping> {
        self.servers.iter_mut().flat_map(|s| s.mappings.iter_mut())
    }

    /// Recount the summary after the controller has enriched mappings.
    pub fn recount(&mut self) {
        let mut s = Summary { servers: self.servers.len(), pools: self.pools.len(), policies: self.policies.len(), ..Summary::default() };
        for m in self.mappings() {
            s.mappings += 1;
            match m.status {
                Status::Ready => s.ready += 1,
                Status::Attention => s.attention += 1,
                Status::Blocked => s.blocked += 1,
            }
            if m.inbound.scheme.contains("https") {
                s.https_mappings += 1;
            }
        }
        let all = self
            .global
            .iter()
            .chain(self.servers.iter().flat_map(|sv| sv.settings.iter()))
            .chain(self.mappings().flat_map(|m| m.settings.iter()))
            .chain(self.pools.iter().flat_map(|p| p.settings.iter()));
        // the same directive can apply to several mappings or pool variants: count it once
        s.not_migrated =
            all.filter(|x| x.effect == Effect::NotMigrated).map(|x| (x.line, &x.directive, &x.value)).collect::<BTreeSet<_>>().len();
        self.summary = s;
    }
}

/// Parse and analyze nginx configuration text.
pub fn analyze(text: &str) -> Result<ImportPlan, ParseError> {
    analyze_with(text, &Limits::default())
}

pub fn analyze_with(text: &str, limits: &Limits) -> Result<ImportPlan, ParseError> {
    let tree = parse(text, limits)?;
    let mut a = Analyzer::default();
    a.run(&tree);
    let mut plan = ImportPlan {
        digest: hex::encode(Sha256::digest(text.as_bytes())),
        summary: Summary::default(),
        servers: a.servers,
        pools: a.pools,
        policies: a.policies,
        global: a.global,
    };
    for m in plan.mappings_mut() {
        m.finalize();
    }
    plan.recount();
    Ok(plan)
}

// ------------------------------------------------------------------ helpers

fn setting(d: &Directive, effect: Effect, message: impl Into<String>) -> Setting {
    Setting { directive: d.name.clone(), value: display_value(d), line: d.line, effect, message: message.into() }
}

fn display_value(d: &Directive) -> String {
    if is_secret_key(&d.name) {
        return REDACTED.to_string();
    }
    if d.name == "proxy_set_header" || d.name == "add_header" || d.name == "more_set_headers" {
        if let Some(h) = d.args.first() {
            if is_secret_key(h) {
                return format!("{h} {REDACTED}");
            }
        }
    }
    redact_text(&d.args.join(" "))
}

/// nginx time value (`30`, `500ms`, `1m30s`) in milliseconds.
pub fn parse_time_ms(v: &str) -> Option<u64> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    let mut num = String::new();
    let chars: Vec<char> = v.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            num.push(c);
            i += 1;
            continue;
        }
        let n: u64 = num.parse().ok()?;
        num.clear();
        let (mult, step) = match c {
            'm' if chars.get(i + 1) == Some(&'s') => (1, 2),
            's' => (1000, 1),
            'm' => (60_000, 1),
            'h' => (3_600_000, 1),
            'd' => (86_400_000, 1),
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(mult)?)?;
        i += step;
    }
    if !num.is_empty() {
        total = total.checked_add(num.parse::<u64>().ok()?.checked_mul(1000)?)?;
    }
    Some(total)
}

/// nginx size value (`10m`, `512k`, `1g`, `100`) in bytes.
pub fn parse_size(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, mult) = match v.chars().last()? {
        'k' | 'K' => (&v[..v.len() - 1], 1024),
        'm' | 'M' => (&v[..v.len() - 1], 1024 * 1024),
        'g' | 'G' => (&v[..v.len() - 1], 1024 * 1024 * 1024),
        _ => (v, 1),
    };
    num.parse::<u64>().ok()?.checked_mul(mult)
}

fn sanitize_name(raw: &str) -> String {
    let s: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '-' }).collect();
    let s = s.trim_matches('-').to_string();
    let s = if s.is_empty() { "imported".to_string() } else { s };
    s.chars().take(90).collect()
}

/// Directives inherited from http → server → location (an inner level replaces the
/// outer set of the same kind, as nginx does for array directives).
fn inherit_kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "allow" | "deny" => "access",
        "proxy_connect_timeout" => "proxy_connect_timeout",
        "proxy_read_timeout" => "proxy_read_timeout",
        "proxy_send_timeout" => "proxy_send_timeout",
        "client_max_body_size" => "client_max_body_size",
        "limit_req" => "limit_req",
        "proxy_set_header" => "proxy_set_header",
        "proxy_http_version" => "proxy_http_version",
        "proxy_ssl_server_name" => "proxy_ssl_server_name",
        "proxy_ssl_name" => "proxy_ssl_name",
        "proxy_ssl_verify" => "proxy_ssl_verify",
        "add_header" => "add_header",
        "proxy_buffering" => "proxy_buffering",
        "proxy_redirect" => "proxy_redirect",
        "proxy_hide_header" => "proxy_hide_header",
        "auth_basic" => "auth_basic",
        "auth_basic_user_file" => "auth_basic_user_file",
        "auth_request" => "auth_request",
        "auth_jwt" => "auth_jwt",
        "ssl_verify_client" => "ssl_verify_client",
        "ssl_certificate" => "ssl_certificate",
        "ssl_certificate_key" => "ssl_certificate_key",
        "ssl_protocols" => "ssl_protocols",
        "ssl_ciphers" => "ssl_ciphers",
        _ => return None,
    })
}

#[derive(Clone, Default)]
struct Ctx {
    inherited: BTreeMap<&'static str, Vec<Directive>>,
}

impl Ctx {
    fn enter(&self, block: &[Directive]) -> Ctx {
        let mut next = self.clone();
        let mut seen: BTreeSet<&'static str> = BTreeSet::new();
        for d in block {
            if let Some(k) = inherit_kind(&d.name) {
                if seen.insert(k) {
                    next.inherited.insert(k, vec![]);
                }
                next.inherited.get_mut(k).expect("inserted").push(d.clone());
            }
        }
        next
    }

    fn get(&self, kind: &str) -> &[Directive] {
        self.inherited.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }

    fn last_arg(&self, kind: &str) -> Option<(&Directive, &str)> {
        self.get(kind).last().and_then(|d| d.args.first().map(|a| (d, a.as_str())))
    }
}

/// Authentication nginx applies to a location (inherited from http/server unless
/// switched `off`). RustGate cannot enforce any of it, so each one blocks the mapping:
/// a draft route without it would serve the location to anyone.
fn auth_blockers(ctx: &Ctx) -> Vec<String> {
    let mut out = vec![];
    for kind in ["auth_basic", "auth_request", "auth_jwt"] {
        if let Some((d, v)) = ctx.last_arg(kind) {
            if v != "off" {
                out.push(format!(
                    "nginx requires authentication here ({kind} on line {}); RustGate can't enforce it, so the route would be open to anyone. Protect the upstream itself, then import without it",
                    d.line
                ));
            }
        }
    }
    if let Some((d, v)) = ctx.last_arg("ssl_verify_client") {
        if v != "off" {
            out.push(format!(
                "nginx checks client certificates here (ssl_verify_client {v} on line {}); RustGate can't, so the route would be open to anyone",
                d.line
            ));
        }
    }
    out
}

/// Classify a directive that is not consumed by the mapping logic.
fn classify(d: &Directive) -> Setting {
    use Effect::*;
    let n = d.name.as_str();
    if n == "proxy_set_header" {
        return classify_header(d);
    }
    let (effect, msg): (Effect, String) = match n {
        "proxy_http_version" => (Automatic, "RustGate speaks HTTP/1.1 to upstreams and handles upgrades".into()),
        "proxy_redirect"
        | "proxy_buffering"
        | "proxy_buffers"
        | "proxy_buffer_size"
        | "proxy_busy_buffers_size"
        | "proxy_request_buffering"
        | "client_body_buffer_size"
        | "client_header_buffer_size"
        | "large_client_header_buffers"
        | "proxy_max_temp_file_size" => (Automatic, "RustGate manages buffering itself".into()),
        "access_log" | "error_log" | "log_format" | "log_not_found" => {
            (Automatic, "RustGate records request logs and events itself".into())
        }
        "keepalive_timeout"
        | "keepalive_requests"
        | "sendfile"
        | "tcp_nopush"
        | "tcp_nodelay"
        | "server_tokens"
        | "charset"
        | "types_hash_max_size"
        | "server_names_hash_bucket_size"
        | "default_type"
        | "reset_timedout_connection"
        | "send_timeout"
        | "client_body_timeout"
        | "client_header_timeout"
        | "http2"
        | "resolver"
        | "resolver_timeout"
        | "server_name_in_redirect"
        | "port_in_redirect"
        | "absolute_redirect"
        | "underscores_in_headers"
        | "ignore_invalid_headers" => (Automatic, "Connection handling is RustGate's own".into()),
        n if n.starts_with("gzip") => (Automatic, "Compression is left to the upstream".into()),
        "proxy_send_timeout" => (Automatic, "RustGate has no separate send timeout".into()),
        "ssl_protocols"
        | "ssl_ciphers"
        | "ssl_prefer_server_ciphers"
        | "ssl_session_cache"
        | "ssl_session_timeout"
        | "ssl_session_tickets"
        | "ssl_stapling"
        | "ssl_stapling_verify"
        | "ssl_dhparam"
        | "ssl_ecdh_curve"
        | "ssl_ecdh_curves"
        | "ssl_trusted_certificate"
        | "ssl_buffer_size"
        | "ssl_early_data"
        | "ssl_conf_command"
        | "ssl" => (Automatic, "RustGate applies its own TLS settings".into()),
        "worker_processes"
        | "worker_connections"
        | "worker_rlimit_nofile"
        | "worker_cpu_affinity"
        | "multi_accept"
        | "use"
        | "pid"
        | "user"
        | "load_module"
        | "pcre_jit"
        | "daemon"
        | "master_process"
        | "thread_pool"
        | "accept_mutex" => (Automatic, "Process settings don't apply to RustGate".into()),
        "include" => {
            let file = d.args.first().map(String::as_str).unwrap_or("");
            if file.ends_with("mime.types") {
                (Automatic, "MIME types aren't needed by a reverse proxy".into())
            } else {
                (NotMigrated, "Included files are not read. Paste their contents into the file and import again".into())
            }
        }
        "add_header" | "more_set_headers" => (NotMigrated, "Response headers are not added by RustGate".into()),
        "proxy_hide_header" | "proxy_pass_header" | "proxy_ignore_headers" => {
            (NotMigrated, "Response header filtering is not supported".into())
        }
        "rewrite" => (NotMigrated, "URL rewriting is not supported; only prefix stripping is".into()),
        "return" => (NotMigrated, "Fixed responses and redirects other than HTTP→HTTPS are not supported".into()),
        "if" | "set" => (NotMigrated, "Conditional logic is not supported".into()),
        "map" if d.args.first().map(String::as_str) == Some("$http_upgrade") => {
            (Automatic, "WebSocket Connection header mapping: RustGate handles upgrades itself".into())
        }
        "map" | "geo" | "split_clients" => (NotMigrated, "Variables computed with map/geo are not supported".into()),
        "auth_basic" | "auth_basic_user_file" | "auth_request" | "auth_jwt" | "satisfy" => (
            NotMigrated,
            "Authentication at the proxy is not supported; locations that require it are blocked. Protect the upstream itself".into(),
        ),
        "error_page" | "proxy_intercept_errors" => (NotMigrated, "Custom error pages are not supported".into()),
        "root" | "alias" | "index" | "try_files" | "autoindex" | "expires" | "etag" | "open_file_cache" => {
            (NotMigrated, "RustGate is a reverse proxy and doesn't serve files".into())
        }
        "grpc_pass" | "uwsgi_pass" | "scgi_pass" | "memcached_pass" => (NotMigrated, "Only HTTP proxy_pass is supported".into()),
        n if n.starts_with("fastcgi_") || n.starts_with("uwsgi_") || n.starts_with("scgi_") || n.starts_with("grpc_") => {
            (NotMigrated, "Only HTTP proxy_pass is supported".into())
        }
        n if n.starts_with("proxy_cache") || n == "proxy_no_cache" => (NotMigrated, "Response caching is not supported".into()),
        n if n.starts_with("sub_filter") => (NotMigrated, "Response body rewriting is not supported".into()),
        "limit_conn" | "limit_conn_zone" | "limit_rate" | "limit_rate_after" | "limit_conn_status" | "limit_req_status" => {
            (NotMigrated, "Only request-rate limiting is supported".into())
        }
        "ssl_client_certificate" | "ssl_verify_client" | "ssl_verify_depth" | "ssl_crl" => {
            (NotMigrated, "Client certificate authentication is not supported; servers that require it are blocked".into())
        }
        "proxy_ssl_certificate"
        | "proxy_ssl_certificate_key"
        | "proxy_ssl_trusted_certificate"
        | "proxy_ssl_verify"
        | "proxy_ssl_verify_depth"
        | "proxy_ssl_protocols"
        | "proxy_ssl_ciphers" => (NotMigrated, "Review upstream TLS on the pool; this setting is not carried over".into()),
        "real_ip_header" | "set_real_ip_from" | "real_ip_recursive" => {
            (NotMigrated, "Set trusted proxies on the gateway instead (Settings → Gateway networks)".into())
        }
        "stream" => (NotMigrated, "TCP/UDP proxying (stream) is not supported".into()),
        "mirror" | "internal" | "post_action" => (NotMigrated, "Not supported".into()),
        "events" => (Automatic, "Process settings don't apply to RustGate".into()),
        _ => (NotMigrated, "Not recognised by the importer".into()),
    };
    setting(d, effect, msg)
}

fn classify_header(d: &Directive) -> Setting {
    let name = d.args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let value = d.args.get(1).map(String::as_str).unwrap_or("");
    match name.as_str() {
        "host" if value == "$host" || value == "$http_host" => setting(d, Effect::Automatic, "RustGate forwards the client Host header"),
        "host" => setting(d, Effect::NotMigrated, "A fixed Host header is not supported; the client Host is forwarded"),
        "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host" => {
            setting(d, Effect::Automatic, "RustGate sets X-Forwarded-For, -Proto and -Host itself")
        }
        "x-real-ip" => setting(d, Effect::Approximated, "RustGate doesn't send X-Real-IP; read the client from X-Forwarded-For"),
        "x-forwarded-port" | "forwarded" => setting(d, Effect::NotMigrated, "RustGate sends X-Forwarded-For, -Proto and -Host only"),
        "upgrade" | "connection" => setting(d, Effect::Migrated, "WebSocket upgrade: the route gets WebSocket enabled"),
        _ => setting(d, Effect::NotMigrated, "Custom request headers are not set by RustGate"),
    }
}

// ------------------------------------------------------------------ analyzer

struct Upstream {
    line: u32,
    servers: Vec<(String, u32)>,
    settings: Vec<Setting>,
}

struct LimitZone {
    rate_per_sec: i32,
    approximated: Option<String>,
    per_client: bool,
}

#[derive(Default)]
struct Analyzer {
    upstreams: BTreeMap<String, Upstream>,
    zones: BTreeMap<String, LimitZone>,
    servers: Vec<ServerPlan>,
    pools: Vec<PoolPlan>,
    policies: Vec<PolicyPlan>,
    global: Vec<Setting>,
    redirect_names: BTreeSet<String>,
    https_names: BTreeSet<String>,
}

struct ServerInfo {
    line: u32,
    scheme: String,
    ports: Vec<u16>,
    names: Vec<String>,
    https: bool,
    cert: Option<String>,
    key: Option<String>,
    protocols: Vec<String>,
    /// `if ($scheme = http) { return 301 https://... }` inside an HTTP+HTTPS server.
    self_redirect: bool,
}

fn is_https_return(d: &Directive) -> bool {
    d.name == "return"
        && matches!(d.args.first().map(String::as_str), Some("301" | "302" | "307" | "308"))
        && d.args.get(1).is_some_and(|u| u.starts_with("https://"))
}

impl Analyzer {
    fn run(&mut self, tree: &[Directive]) {
        // http-level context: explicit http blocks, or a bare site file of server blocks
        let mut http_blocks: Vec<&[Directive]> = vec![];
        if tree.iter().any(|d| d.name == "http") {
            for d in tree {
                match (d.name.as_str(), &d.block) {
                    ("http", Some(b)) => http_blocks.push(b),
                    _ => self.global.push(classify(d)),
                }
            }
        } else {
            http_blocks.push(tree);
        }
        for block in &http_blocks {
            self.collect_http(block);
        }
        let mut server_blocks = vec![];
        for block in &http_blocks {
            let ctx = Ctx::default().enter(block);
            for d in block.iter() {
                if d.name == "server" {
                    if let Some(b) = &d.block {
                        server_blocks.push((d, b, ctx.clone()));
                    }
                }
            }
        }
        // first pass: which names are HTTP→HTTPS redirects and which are served over HTTPS
        let infos: Vec<ServerInfo> = server_blocks.iter().map(|(d, b, ctx)| server_info(d, b, &ctx.enter(b))).collect();
        for (info, (_, b, _)) in infos.iter().zip(&server_blocks) {
            let names = info.names.iter().map(|n| normalize_route_host(n.trim_start_matches('.')).unwrap_or_else(|_| n.clone()));
            if is_redirect_server(info, b) {
                self.redirect_names.extend(names);
            } else if info.https {
                self.https_names.extend(names);
            }
        }
        for (info, (_, b, ctx)) in infos.into_iter().zip(server_blocks) {
            self.server(info, b, &ctx.enter(b));
        }
    }

    fn collect_http(&mut self, block: &[Directive]) {
        for d in block {
            match d.name.as_str() {
                "server" => {}
                "upstream" => {
                    let name = d.args.first().cloned().unwrap_or_default();
                    let mut up = Upstream { line: d.line, servers: vec![], settings: vec![] };
                    for x in d.block.as_deref().unwrap_or(&[]) {
                        self.upstream_directive(x, &mut up);
                    }
                    self.upstreams.insert(name, up);
                }
                "limit_req_zone" => self.limit_zone(d),
                _ if inherit_kind(&d.name).is_some() => {}
                _ => self.global.push(classify(d)),
            }
        }
    }

    fn upstream_directive(&self, x: &Directive, up: &mut Upstream) {
        match x.name.as_str() {
            "server" => {
                let addr = x.args.first().cloned().unwrap_or_default();
                let params: Vec<&str> = x.args.iter().skip(1).map(String::as_str).collect();
                if addr.starts_with("unix:") {
                    up.settings.push(setting(x, Effect::NotMigrated, "Unix socket targets are not supported"));
                } else if params.contains(&"backup") {
                    up.settings.push(setting(x, Effect::NotMigrated, "Backup servers are left out; RustGate has no standby targets"));
                } else if params.contains(&"down") {
                    up.settings.push(setting(x, Effect::NotMigrated, "Marked down in nginx, so left out"));
                } else {
                    up.servers.push((addr, x.line));
                    if !params.is_empty() {
                        up.settings.push(setting(
                            x,
                            Effect::Approximated,
                            "Target kept; weight, max_fails and similar options are ignored (RustGate balances evenly across healthy targets)",
                        ));
                    } else {
                        up.settings.push(setting(x, Effect::Migrated, "Target"));
                    }
                }
            }
            "least_conn" | "ip_hash" | "hash" | "random" => {
                up.settings.push(setting(x, Effect::Approximated, "RustGate uses round robin across healthy targets"));
            }
            "keepalive" | "keepalive_timeout" | "keepalive_requests" | "zone" | "keepalive_time" => {
                up.settings.push(setting(x, Effect::Automatic, "Connection reuse is RustGate's own"));
            }
            _ => up.settings.push(classify(x)),
        }
    }

    fn limit_zone(&mut self, d: &Directive) {
        let key = d.args.first().map(String::as_str).unwrap_or("");
        let mut name = None;
        let mut rate = None;
        for a in &d.args {
            if let Some(z) = a.strip_prefix("zone=") {
                name = z.split(':').next().map(str::to_string);
            }
            if let Some(r) = a.strip_prefix("rate=") {
                rate = Some(r.to_string());
            }
        }
        let (Some(name), Some(rate)) = (name, rate) else { return };
        let (per_sec, approx) = if let Some(n) = rate.strip_suffix("r/s").and_then(|n| n.parse::<i32>().ok()) {
            (n.max(1), None)
        } else if let Some(n) = rate.strip_suffix("r/m").and_then(|n| n.parse::<i32>().ok()) {
            let ps = ((n + 59) / 60).max(1);
            (ps, Some(format!("{n} requests per minute becomes {ps} per second")))
        } else {
            return;
        };
        let per_client = key == "$binary_remote_addr" || key == "$remote_addr";
        self.zones.insert(name, LimitZone { rate_per_sec: per_sec.min(100_000), approximated: approx, per_client });
    }

    fn server(&mut self, info: ServerInfo, block: &[Directive], ctx: &Ctx) {
        let redirect = is_redirect_server(&info, block);
        let mut plan = ServerPlan {
            line: info.line,
            names: info.names.clone(),
            listen: listens(block),
            role: if redirect { "redirect".into() } else { "proxy".into() },
            settings: vec![],
            mappings: vec![],
        };
        for d in block {
            match d.name.as_str() {
                "listen" => {
                    let port = listen_port(d);
                    if port != 80 && port != 443 {
                        plan.settings.push(setting(
                            d,
                            Effect::Approximated,
                            format!("RustGate serves on its own HTTP and HTTPS listeners; port {port} is not kept"),
                        ));
                    } else {
                        plan.settings.push(setting(d, Effect::Migrated, "Inbound listener"));
                    }
                }
                "server_name" => plan.settings.push(setting(d, Effect::Migrated, "Becomes the route host")),
                "location" | "server" => {}
                "if" if info.self_redirect => {
                    plan.settings.push(setting(d, Effect::Migrated, "Redirect to HTTPS becomes Force HTTPS on this server's routes"))
                }
                "return" if redirect => {
                    let to_https = info
                        .names
                        .iter()
                        .any(|n| self.https_names.contains(&normalize_route_host(n.trim_start_matches('.')).unwrap_or_else(|_| n.clone())));
                    plan.settings.push(if to_https {
                        setting(d, Effect::Migrated, "HTTP→HTTPS redirect becomes Force HTTPS on the matching routes")
                    } else {
                        setting(d, Effect::NotMigrated, "Redirects to HTTPS, but no HTTPS server block with the same name was found")
                    });
                }
                "ssl_certificate" | "ssl_certificate_key" => plan.settings.push(setting(
                    d,
                    Effect::Approximated,
                    "Files are not read. Upload this certificate under Certificates; matching routes use it",
                )),
                // inherited for the auth check, but shown here: per-route lists skip ssl_*
                "ssl_verify_client" => plan.settings.push(classify(d)),
                _ if inherit_kind(&d.name).is_some() => {}
                _ => plan.settings.push(classify(d)),
            }
        }
        if redirect {
            self.servers.push(plan);
            return;
        }
        let locations: Vec<&Directive> = block.iter().filter(|d| d.name == "location").collect();
        if locations.is_empty() {
            plan.role = "other".into();
        }
        for loc in locations {
            self.location(&info, loc, ctx, &mut plan.mappings);
        }
        if plan.mappings.is_empty() && plan.role == "proxy" {
            plan.role = "other".into();
        }
        self.servers.push(plan);
    }

    fn location(&mut self, info: &ServerInfo, loc: &Directive, outer: &Ctx, out: &mut Vec<Mapping>) {
        let block = loc.block.as_deref().unwrap_or(&[]);
        let ctx = outer.enter(block);
        let (match_kind, path) = location_match(&loc.args);
        let proxy_pass = block.iter().find(|d| d.name == "proxy_pass");
        // nested locations are analysed in their own right
        for inner in block.iter().filter(|d| d.name == "location") {
            self.location(info, inner, &ctx, out);
        }
        if proxy_pass.is_none()
            && block.iter().any(|d| d.name == "location")
            && !block.iter().any(|d| matches!(d.name.as_str(), "return" | "root" | "alias" | "try_files"))
        {
            return;
        }
        let hosts = host_entries(&info.names);
        for (server_name, host, host_issue, host_warning) in hosts {
            let mut m = Mapping {
                key: format!("{}:{}:{}", info.line, loc.line, host.clone().unwrap_or_else(|| "-".into())),
                server_line: info.line,
                line: loc.line,
                inbound: Inbound {
                    scheme: info.scheme.clone(),
                    ports: info.ports.clone(),
                    server_name,
                    location: loc.args.join(" "),
                    match_kind: match_kind.to_string(),
                },
                route: RouteDraft {
                    host: host.clone(),
                    prefix: None,
                    strip_prefix: false,
                    websocket: false,
                    force_https: false,
                    pool: None,
                    policy: None,
                },
                outbound: None,
                tls: None,
                settings: vec![],
                blockers: host_issue.into_iter().collect(),
                warnings: host_warning.into_iter().collect(),
                status: Status::Ready,
            };
            self.fill_mapping(&mut m, info, match_kind, &path, proxy_pass, block, &ctx);
            out.push(m);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_mapping(
        &mut self,
        m: &mut Mapping,
        info: &ServerInfo,
        match_kind: &str,
        path: &str,
        proxy_pass: Option<&Directive>,
        block: &[Directive],
        ctx: &Ctx,
    ) {
        // nginx authentication RustGate can't enforce: importing would open the location
        m.blockers.extend(auth_blockers(ctx));
        // inbound path
        match match_kind {
            "regex" => m.blockers.push("Regular-expression locations can't be imported; RustGate matches path prefixes".into()),
            "named" => m.blockers.push("Named locations (@name) are internal to nginx and are not imported".into()),
            _ => match normalize_prefix(path) {
                Ok(p) => {
                    if match_kind == "exact" {
                        m.warnings.push(format!("Exact match '= {path}' becomes a prefix match on {p}"));
                    }
                    m.route.prefix = Some(p);
                }
                Err(e) => m.blockers.push(format!("Path '{path}' is not a valid prefix: {e}")),
            },
        }
        // TLS
        if info.https {
            m.tls = Some(TlsInfo {
                certificate_path: info.cert.clone(),
                key_path: info.key.clone(),
                protocols: info.protocols.clone(),
                certificate_id: None,
                certificate_name: None,
            });
            if let Some(h) = &m.route.host {
                if self.redirect_names.contains(h) || info.self_redirect {
                    m.route.force_https = true;
                }
            }
        }
        // outbound
        let Some(pp) = proxy_pass else {
            if block.iter().any(|d| d.name == "return") {
                m.blockers.push("This location returns a fixed response; there is no upstream to proxy to".into());
            } else {
                m.blockers.push("No proxy_pass: this location serves files or nothing, which RustGate doesn't do".into());
            }
            self.collect_settings(m, block, ctx);
            return;
        };
        let websocket = detect_websocket(ctx);
        m.route.websocket = websocket;
        let outbound = self.outbound(pp, m);
        if let Some(ob) = &outbound {
            if let (Some(p), Some(prefix)) = (&ob.path, &m.route.prefix) {
                let raw = path;
                if p == raw {
                    // proxied unchanged
                } else if p == "/" {
                    m.route.strip_prefix = prefix != "/";
                } else {
                    m.blockers.push(format!("proxy_pass rewrites {raw} to {p}; RustGate can only strip the prefix"));
                }
            }
        }
        // pool
        if let Some(ob) = &outbound {
            if !ob.targets.is_empty() {
                let pool = self.pool_for(ob, m, ctx, websocket);
                m.route.pool = Some(pool);
            }
        }
        m.outbound = outbound;
        // policy
        let policy = self.policy_for(m, ctx);
        m.route.policy = policy;
        self.collect_settings(m, block, ctx);
        if m.settings.iter().any(|s| s.effect == Effect::NotMigrated) {
            let n = m.settings.iter().filter(|s| s.effect == Effect::NotMigrated).count();
            m.warnings.push(format!("{n} setting(s) are not migrated; see Other"));
        }
        if m.settings.iter().any(|s| s.effect == Effect::Approximated) {
            m.warnings.push("Some settings behave differently; see Other".into());
        }
    }

    fn outbound(&self, pp: &Directive, m: &mut Mapping) -> Option<Outbound> {
        let raw = pp.args.first().cloned().unwrap_or_default();
        if raw.contains('$') {
            m.blockers.push(format!("proxy_pass {raw} uses variables; RustGate needs a fixed upstream"));
            return None;
        }
        let (scheme, rest) = if let Some(r) = raw.strip_prefix("http://") {
            ("http", r)
        } else if let Some(r) = raw.strip_prefix("https://") {
            ("https", r)
        } else {
            m.blockers.push(format!("proxy_pass {raw} is not an http:// or https:// address"));
            return None;
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], Some(rest[i..].to_string())),
            None => (rest, None),
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        let mut ob = Outbound { proxy_pass: raw.clone(), scheme: scheme.into(), upstream: None, targets: vec![], path };
        let add_port = |a: &str| -> String {
            if a.starts_with('[') {
                if a.contains("]:") {
                    a.to_string()
                } else {
                    format!("{a}:{default_port}")
                }
            } else if a.contains(':') {
                a.to_string()
            } else {
                format!("{a}:{default_port}")
            }
        };
        if let Some(up) = self.upstreams.get(authority) {
            ob.upstream = Some(authority.to_string());
            for (addr, _) in &up.servers {
                let t = add_port(addr);
                if parse_target(&t).is_some() {
                    ob.targets.push(t);
                } else {
                    m.warnings.push(format!("Upstream target {addr} is not a valid host:port and was left out"));
                }
            }
            if ob.targets.is_empty() {
                m.blockers.push(format!("Upstream {authority} has no usable targets"));
            }
        } else {
            let t = add_port(authority);
            if parse_target(&t).is_some() {
                ob.targets.push(t);
            } else {
                m.blockers.push(format!("Upstream address {authority} is not a valid host:port"));
            }
        }
        Some(ob)
    }

    fn pool_for(&mut self, ob: &Outbound, m: &mut Mapping, ctx: &Ctx, websocket: bool) -> String {
        let mut connect = DEFAULT_CONNECT_TIMEOUT_MS;
        let mut header = DEFAULT_RESPONSE_HEADER_TIMEOUT_MS;
        let mut idle = DEFAULT_UPGRADE_IDLE_TIMEOUT_MS;
        let mut body = None;
        if let Some((d, v)) = ctx.last_arg("proxy_connect_timeout") {
            match parse_time_ms(v) {
                Some(ms) if ms > 0 => {
                    connect = ms;
                    m.settings.push(setting(d, Effect::Migrated, "Pool connect timeout"));
                }
                _ => m.settings.push(setting(d, Effect::NotMigrated, "Unreadable time value; the default is used")),
            }
        }
        if let Some((d, v)) = ctx.last_arg("proxy_read_timeout") {
            match parse_time_ms(v) {
                Some(ms) if ms > 0 => {
                    header = ms;
                    let msg = if websocket {
                        idle = ms;
                        "Pool response-header timeout and WebSocket idle timeout (nginx measures time between reads)"
                    } else {
                        "Pool response-header timeout (nginx measures time between reads)"
                    };
                    m.settings.push(setting(d, Effect::Approximated, msg));
                }
                _ => m.settings.push(setting(d, Effect::NotMigrated, "Unreadable time value; the default is used")),
            }
        }
        if let Some((d, v)) = ctx.last_arg("client_max_body_size") {
            match parse_size(v) {
                Some(0) => {
                    body = Some(MAX_BODY_CAP);
                    m.settings.push(setting(d, Effect::Approximated, "Unlimited in nginx; RustGate caps request bodies at 1 GiB"));
                }
                Some(b) if b > MAX_BODY_CAP => {
                    body = Some(MAX_BODY_CAP);
                    m.settings.push(setting(d, Effect::Approximated, "Capped at RustGate's 1 GiB maximum"));
                }
                Some(b) => {
                    body = Some(b);
                    m.settings.push(setting(d, Effect::Migrated, "Pool maximum request body"));
                }
                None => m.settings.push(setting(d, Effect::NotMigrated, "Unreadable size; the default is used")),
            }
        }
        let tls = ob.scheme == "https";
        let mut sni = None;
        if tls {
            if let Some((_, v)) = ctx.last_arg("proxy_ssl_name") {
                if !v.contains('$') {
                    sni = Some(v.to_string());
                }
            }
            if sni.is_none() {
                if let Some(host) = ob.targets.first().and_then(|t| parse_target(t)).map(|t| t.0) {
                    if host.parse::<std::net::IpAddr>().is_err() {
                        sni = Some(host);
                    }
                }
            }
            if let Some((d, _)) = ctx.last_arg("proxy_ssl_server_name") {
                m.settings.push(setting(d, Effect::Migrated, "The pool sends SNI to the upstream"));
            }
            if let Some((d, _)) = ctx.last_arg("proxy_ssl_name") {
                m.settings.push(setting(d, Effect::Migrated, "Pool TLS server name"));
            }
        }
        let base = sanitize_name(ob.upstream.as_deref().unwrap_or_else(|| ob.targets.first().map(String::as_str).unwrap_or("upstream")));
        let same = |p: &PoolPlan| {
            p.targets == ob.targets
                && p.tls == tls
                && p.tls_server_name == sni
                && p.connect_ms == connect
                && p.response_header_ms == header
                && p.upgrade_idle_ms == idle
                && p.max_body_bytes == body
        };
        if let Some(p) = self.pools.iter_mut().find(|p| same(p)) {
            p.used_by.push(m.key.clone());
            return p.name.clone();
        }
        let mut name = base.clone();
        let mut n = 2;
        while self.pools.iter().any(|p| p.name == name) {
            name = format!("{base}-{n}");
            n += 1;
        }
        let (source, line, settings) = match ob.upstream.as_ref().and_then(|u| self.upstreams.get(u).map(|x| (u, x))) {
            Some((u, up)) => (format!("upstream {u}"), up.line, up.settings.clone()),
            None => ("proxy_pass".to_string(), m.line, vec![]),
        };
        self.pools.push(PoolPlan {
            name: name.clone(),
            source,
            line,
            targets: ob.targets.clone(),
            tls,
            tls_server_name: sni,
            connect_ms: connect,
            response_header_ms: header,
            upgrade_idle_ms: idle,
            max_body_bytes: body,
            settings,
            used_by: vec![m.key.clone()],
        });
        name
    }

    fn policy_for(&mut self, m: &mut Mapping, ctx: &Ctx) -> Option<String> {
        let (allow, deny, notes) = access_rules(ctx.get("access"));
        for (d, effect, msg) in notes {
            m.settings.push(setting(&d, effect, msg));
        }
        let mut rate = None;
        let mut burst = None;
        let limits = ctx.get("limit_req");
        for (i, d) in limits.iter().enumerate() {
            if i > 0 {
                m.settings.push(setting(d, Effect::NotMigrated, "Only one rate limit per route is supported"));
                continue;
            }
            let zone = d.args.iter().find_map(|a| a.strip_prefix("zone=")).unwrap_or("");
            let Some(z) = self.zones.get(zone) else {
                m.settings.push(setting(d, Effect::NotMigrated, format!("limit_req_zone {zone} was not found")));
                continue;
            };
            let b = d.args.iter().find_map(|a| a.strip_prefix("burst=")).and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
            let mut notes = vec![];
            if let Some(a) = &z.approximated {
                notes.push(a.clone());
            }
            if !z.per_client {
                notes.push("RustGate limits per client IP; the nginx zone key differs".into());
            }
            let burst_v = if b <= 0 {
                notes.push(format!("No burst in nginx; burst is set to the rate ({})", z.rate_per_sec));
                z.rate_per_sec
            } else {
                b.min(100_000)
            };
            if d.args.iter().any(|a| a == "nodelay" || a.starts_with("delay=")) {
                notes.push("Delay options are not carried over".into());
            }
            rate = Some(z.rate_per_sec);
            burst = Some(burst_v);
            if notes.is_empty() {
                m.settings.push(setting(d, Effect::Migrated, format!("Policy rate {} per second, burst {burst_v}", z.rate_per_sec)));
            } else {
                m.settings.push(setting(d, Effect::Approximated, notes.join(". ")));
            }
        }
        if allow.is_empty() && deny.is_empty() && rate.is_none() {
            return None;
        }
        if let Some(p) =
            self.policies.iter_mut().find(|p| p.allow_cidrs == allow && p.deny_cidrs == deny && p.rate_per_sec == rate && p.burst == burst)
        {
            p.used_by.push(m.key.clone());
            return Some(p.name.clone());
        }
        let name = format!("nginx-policy-{}", self.policies.len() + 1);
        self.policies.push(PolicyPlan {
            name: name.clone(),
            allow_cidrs: allow,
            deny_cidrs: deny,
            rate_per_sec: rate,
            burst,
            used_by: vec![m.key.clone()],
        });
        Some(name)
    }

    /// Everything that applies to this location but wasn't consumed above.
    fn collect_settings(&self, m: &mut Mapping, block: &[Directive], ctx: &Ctx) {
        let consumed = [
            "access",
            "limit_req",
            "proxy_connect_timeout",
            "proxy_read_timeout",
            "client_max_body_size",
            "proxy_ssl_name",
            "proxy_ssl_server_name",
            "ssl_certificate",
            "ssl_certificate_key",
        ];
        for (kind, ds) in &ctx.inherited {
            if consumed.contains(kind) || kind.starts_with("ssl_") {
                continue;
            }
            for d in ds {
                m.settings.push(classify(d));
            }
        }
        for d in block {
            if d.name == "location" || d.name == "proxy_pass" || inherit_kind(&d.name).is_some() {
                continue;
            }
            m.settings.push(classify(d));
        }
        m.settings.sort_by_key(|s| s.line);
    }
}

fn server_info(d: &Directive, block: &[Directive], ctx: &Ctx) -> ServerInfo {
    let ls = listens(block);
    let ssl_on = block.iter().any(|x| x.name == "ssl" && x.args.first().map(String::as_str) == Some("on"));
    let mut ports: Vec<u16> = ls.iter().map(|l| l.port).collect();
    if ports.is_empty() {
        ports.push(80);
    }
    ports.sort_unstable();
    ports.dedup();
    let any_ssl = ssl_on || ls.iter().any(|l| l.ssl);
    let any_plain = !ssl_on && (ls.is_empty() || ls.iter().any(|l| !l.ssl));
    let scheme = match (any_plain, any_ssl) {
        (true, true) => "http+https",
        (false, true) => "https",
        _ => "http",
    };
    let names = block.iter().filter(|x| x.name == "server_name").flat_map(|x| x.args.iter().cloned()).collect();
    ServerInfo {
        line: d.line,
        scheme: scheme.into(),
        ports,
        names,
        https: any_ssl,
        cert: ctx.last_arg("ssl_certificate").map(|(_, v)| v.to_string()),
        key: ctx.last_arg("ssl_certificate_key").map(|(_, v)| v.to_string()),
        protocols: ctx.get("ssl_protocols").last().map(|d| d.args.clone()).unwrap_or_default(),
        self_redirect: any_ssl
            && block.iter().any(|x| {
                x.name == "if" && x.args.join(" ").contains("$scheme") && x.block.as_deref().unwrap_or(&[]).iter().any(is_https_return)
            }),
    }
}

fn listens(block: &[Directive]) -> Vec<Listen> {
    block
        .iter()
        .filter(|d| d.name == "listen")
        .map(|d| Listen { raw: d.args.join(" "), port: listen_port(d), ssl: d.args.iter().skip(1).any(|a| a == "ssl" || a == "quic") })
        .collect()
}

fn listen_port(d: &Directive) -> u16 {
    let a = d.args.first().map(String::as_str).unwrap_or("80");
    let p = if let Some(i) = a.rfind("]:") {
        &a[i + 2..]
    } else if a.starts_with('[') {
        "80"
    } else if let Some((_, p)) = a.rsplit_once(':') {
        p
    } else {
        a
    };
    p.parse().unwrap_or(80)
}

fn is_redirect_server(info: &ServerInfo, block: &[Directive]) -> bool {
    if info.https {
        return false;
    }
    if block.iter().any(is_https_return) {
        return true;
    }
    let locs: Vec<&Directive> = block.iter().filter(|d| d.name == "location").collect();
    locs.len() == 1
        && locs[0].args.last().map(String::as_str) == Some("/")
        && locs[0].block.as_deref().unwrap_or(&[]).iter().any(is_https_return)
        && !locs[0].block.as_deref().unwrap_or(&[]).iter().any(|d| d.name == "proxy_pass")
}

fn location_match(args: &[String]) -> (&'static str, String) {
    match args {
        [m, p] if m == "=" => ("exact", p.clone()),
        [m, p] if m == "^~" => ("prefix", p.clone()),
        [m, p] if m == "~" || m == "~*" => ("regex", p.clone()),
        [p] if p.starts_with('@') => ("named", p.clone()),
        [p] if p.starts_with('=') => ("exact", p[1..].to_string()),
        [p] if p.starts_with('~') => ("regex", p.clone()),
        [p] => ("prefix", p.clone()),
        _ => ("regex", args.join(" ")),
    }
}

/// (server_name as written, host, blocker, warning) per name.
fn host_entries(names: &[String]) -> Vec<(String, Option<String>, Option<String>, Option<String>)> {
    let real: Vec<&String> = names.iter().filter(|n| !n.is_empty() && n.as_str() != "_" && n.as_str() != "\"\"").collect();
    if real.is_empty() {
        return vec![(
            names.first().cloned().unwrap_or_default(),
            None,
            Some("No server_name: RustGate routes need a host name. Add one in nginx or create the route by hand".into()),
            None,
        )];
    }
    real.into_iter()
        .map(|n| {
            if n.starts_with('~') {
                (n.clone(), None, Some(format!("Regular-expression server_name {n} can't be imported")), None)
            } else if n.contains('*') {
                (n.clone(), None, Some(format!("Wildcard server_name {n} can't be imported; RustGate routes need an exact host")), None)
            } else if let Some(rest) = n.strip_prefix('.') {
                match normalize_route_host(rest) {
                    Ok(h) => {
                        (n.clone(), Some(h.clone()), None, Some(format!("{n} also matched subdomains in nginx; only {h} is imported")))
                    }
                    Err(e) => (n.clone(), None, Some(format!("server_name {n} is not a valid host: {e}")), None),
                }
            } else {
                match normalize_route_host(n) {
                    Ok(h) => (n.clone(), Some(h), None, None),
                    Err(e) => (n.clone(), None, Some(format!("server_name {n} is not a valid host: {e}")), None),
                }
            }
        })
        .collect()
}

fn detect_websocket(ctx: &Ctx) -> bool {
    let headers = ctx.get("proxy_set_header");
    let has = |name: &str, pred: &dyn Fn(&str) -> bool| {
        headers.iter().any(|d| d.args.first().is_some_and(|h| h.eq_ignore_ascii_case(name)) && d.args.get(1).is_some_and(|v| pred(v)))
    };
    has("upgrade", &|v| v.contains("$http_upgrade")) && has("connection", &|v| v.to_ascii_lowercase().contains("upgrade"))
}

type AccessNotes = Vec<(Directive, Effect, String)>;

/// nginx allow/deny is first-match; RustGate's policy is "deny wins, then the allow list".
fn access_rules(rules: &[Directive]) -> (Vec<String>, Vec<String>, AccessNotes) {
    let mut allow: Vec<IpNet> = vec![];
    let mut deny: Vec<IpNet> = vec![];
    let mut notes: AccessNotes = vec![];
    let mut terminal: Option<&str> = None;
    let mut seen_allow: Vec<IpNet> = vec![];
    for d in rules {
        let v = d.args.first().map(String::as_str).unwrap_or("");
        if terminal.is_some() {
            notes.push((d.clone(), Effect::NotMigrated, "Never reached in nginx: an earlier 'all' rule decides first".into()));
            continue;
        }
        if v == "all" {
            terminal = Some(if d.name == "deny" { "deny" } else { "allow" });
            notes.push((
                d.clone(),
                Effect::Migrated,
                if d.name == "deny" { "Only the allowed addresses get through" } else { "Everyone else is allowed" }.into(),
            ));
            continue;
        }
        let net = v.parse::<IpNet>().ok().or_else(|| v.parse::<std::net::IpAddr>().ok().map(IpNet::from));
        let Some(net) = net.map(|n| n.trunc()) else {
            notes.push((d.clone(), Effect::NotMigrated, "Only IP addresses and CIDR ranges are supported".into()));
            continue;
        };
        if d.name == "allow" {
            allow.push(net);
            seen_allow.push(net);
            notes.push((d.clone(), Effect::Migrated, "Policy allow list".into()));
        } else {
            let shadowed = seen_allow.iter().any(|a| a.contains(&net) || net.contains(a));
            deny.push(net);
            if shadowed {
                notes.push((
                    d.clone(),
                    Effect::Approximated,
                    "nginx allows part of this range by an earlier rule; in RustGate deny always wins".into(),
                ));
            } else {
                notes.push((d.clone(), Effect::Migrated, "Policy deny list".into()));
            }
        }
    }
    let allow_out: Vec<String> = if terminal == Some("deny") {
        allow.iter().map(|n| n.to_string()).collect()
    } else {
        // without a final `deny all`, nginx allow rules only shield later denies
        for n in notes
            .iter_mut()
            .filter(|n| n.0.name == "allow" && n.1 == Effect::Migrated && n.0.args.first().map(String::as_str) != Some("all"))
        {
            n.1 = Effect::Automatic;
            n.2 = "No effect: without a final 'deny all' everyone is allowed anyway".into();
        }
        vec![]
    };
    let mut deny_out: Vec<String> = deny.iter().map(|n| n.to_string()).collect();
    if terminal == Some("deny") && allow.is_empty() {
        deny_out = vec!["0.0.0.0/0".into(), "::/0".into()];
    }
    (allow_out, deny_out, notes)
}
