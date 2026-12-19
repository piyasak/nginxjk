//! IM-01: nginx configuration import analysis.

use rustgate_nginx_import::{analyze, Effect, ImportPlan, Mapping, Status};

fn fixture() -> ImportPlan {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/nginx/site.conf")).unwrap();
    analyze(&text).unwrap()
}

fn mapping<'a>(plan: &'a ImportPlan, host: &str, location: &str) -> &'a Mapping {
    plan.mappings()
        .find(|m| m.route.host.as_deref() == Some(host) && m.inbound.location == location)
        .unwrap_or_else(|| panic!("no mapping for {host} {location}"))
}

#[test]
fn im01_maps_inbound_to_outbound_for_every_name_and_location() {
    let plan = fixture();
    // 2 names × 6 locations + 1 reports + 1 catch-all
    assert_eq!(plan.summary.mappings, 14);
    assert_eq!(plan.summary.servers, 4);
    let root = mapping(&plan, "shop.example.com", "/");
    assert_eq!(root.inbound.scheme, "https");
    assert_eq!(root.inbound.ports, vec![443]);
    assert_eq!(root.route.prefix.as_deref(), Some("/"));
    assert_eq!(root.outbound.as_ref().unwrap().targets, vec!["10.0.2.5:3000"]);
    assert!(root.route.force_https, "port-80 redirect server folds into Force HTTPS");
    assert!(!root.route.strip_prefix);
    // the www name gets its own route to the same pool
    let www = mapping(&plan, "www.shop.example.com", "/");
    assert_eq!(www.route.pool, root.route.pool);
    let redirect = plan.servers.iter().find(|s| s.role == "redirect").unwrap();
    assert!(redirect.mappings.is_empty());
    assert!(redirect.settings.iter().any(|s| s.directive == "return" && s.effect == Effect::Migrated));
}

#[test]
fn im01_upstream_block_becomes_pool_with_strip_prefix_and_rate_limit() {
    let plan = fixture();
    let api = mapping(&plan, "shop.example.com", "/api/");
    assert_eq!(api.route.prefix.as_deref(), Some("/api"));
    assert!(api.route.strip_prefix, "proxy_pass http://api_backend/ strips the location prefix");
    let ob = api.outbound.as_ref().unwrap();
    assert_eq!(ob.upstream.as_deref(), Some("api_backend"));
    assert_eq!(ob.targets, vec!["10.0.1.10:8080", "10.0.1.11:8080"], "backup server is left out");
    let pool = plan.pools.iter().find(|p| Some(&p.name) == api.route.pool.as_ref()).unwrap();
    assert_eq!(pool.connect_ms, 5_000, "http-level proxy_connect_timeout is inherited");
    assert_eq!(pool.response_header_ms, 60_000);
    assert_eq!(pool.max_body_bytes, Some(20 * 1024 * 1024));
    assert!(pool.settings.iter().any(|s| s.directive == "least_conn" && s.effect == Effect::Approximated));
    assert!(pool.settings.iter().any(|s| s.args_contains("backup") && s.effect == Effect::NotMigrated));
    let policy = plan.policies.iter().find(|p| Some(&p.name) == api.route.policy.as_ref()).unwrap();
    assert_eq!((policy.rate_per_sec, policy.burst), (Some(10), Some(20)));
    assert!(api.settings.iter().any(|s| s.directive == "limit_req" && s.effect == Effect::Approximated), "nodelay is not carried over");
}

trait ArgsContains {
    fn args_contains(&self, needle: &str) -> bool;
}
impl ArgsContains for rustgate_nginx_import::Setting {
    fn args_contains(&self, needle: &str) -> bool {
        self.value.split_whitespace().any(|a| a == needle)
    }
}

#[test]
fn im01_websocket_and_timeouts() {
    let plan = fixture();
    let ws = mapping(&plan, "shop.example.com", "/ws/");
    assert!(ws.route.websocket);
    let pool = plan.pools.iter().find(|p| Some(&p.name) == ws.route.pool.as_ref()).unwrap();
    assert_eq!(pool.upgrade_idle_ms, 3_600_000);
    assert_eq!(pool.response_header_ms, 3_600_000);
    // a different timeout profile is a different pool from the plain / route
    let root = mapping(&plan, "shop.example.com", "/");
    assert_ne!(ws.route.pool, root.route.pool);
}

#[test]
fn im01_access_rules_become_policy_and_rewrites_are_blocked() {
    let plan = fixture();
    let admin = mapping(&plan, "shop.example.com", "/admin/");
    // proxy_pass http://api_backend/admin/ keeps the same path: no strip, no rewrite
    assert!(admin.blockers.is_empty(), "{:?}", admin.blockers);
    assert!(!admin.route.strip_prefix);
    let policy = plan.policies.iter().find(|p| Some(&p.name) == admin.route.policy.as_ref()).unwrap();
    assert_eq!(policy.allow_cidrs, vec!["10.0.0.0/8", "192.168.1.0/24"]);
    assert!(policy.deny_cidrs.is_empty());
    assert_eq!((policy.rate_per_sec, policy.burst), (Some(1), Some(1)), "30r/m rounds up to 1/s with burst = rate");
    assert!(admin.settings.iter().any(|s| s.directive == "add_header" && s.effect == Effect::NotMigrated));
    assert_eq!(admin.status, Status::Attention);
}

#[test]
fn im01_unsupported_locations_and_hosts_are_blocked_with_reasons() {
    let plan = fixture();
    let health = mapping(&plan, "shop.example.com", "= /health");
    assert_eq!(health.status, Status::Blocked);
    assert!(health.blockers[0].contains("fixed response"));
    let php = mapping(&plan, "shop.example.com", "~ \\.php$");
    assert_eq!(php.status, Status::Blocked);
    assert!(php.blockers.iter().any(|b| b.contains("Regular-expression")));
    let catch_all = plan.mappings().find(|m| m.inbound.server_name == "_").unwrap();
    assert_eq!(catch_all.status, Status::Blocked);
    assert!(catch_all.blockers[0].contains("No server_name"));
    let srv = plan.servers.iter().find(|s| s.names == vec!["_"]).unwrap();
    assert!(srv.settings.iter().any(|s| s.directive == "listen" && s.effect == Effect::Approximated && s.message.contains("8080")));
}

#[test]
fn im01_ssl_and_tls_upstream() {
    let plan = fixture();
    let root = mapping(&plan, "shop.example.com", "/");
    let tls = root.tls.as_ref().unwrap();
    assert_eq!(tls.certificate_path.as_deref(), Some("/etc/letsencrypt/live/shop.example.com/fullchain.pem"));
    assert_eq!(tls.protocols, vec!["TLSv1.2", "TLSv1.3"]);
    let reports = mapping(&plan, "reports.internal.example", "/reports");
    assert!(reports.tls.is_none());
    assert_eq!(reports.inbound.scheme, "http");
    let pool = plan.pools.iter().find(|p| Some(&p.name) == reports.route.pool.as_ref()).unwrap();
    assert!(pool.tls);
    assert_eq!(pool.tls_server_name.as_deref(), Some("reports-backend.internal.example"));
    assert_eq!(pool.targets, vec!["reports-backend.internal.example:8443"]);
    assert_eq!(pool.max_body_bytes, Some(1024 * 1024 * 1024), "client_max_body_size 0 is capped");
}

#[test]
fn im01_secrets_in_imported_config_are_redacted() {
    let plan = fixture();
    let json = serde_json::to_string(&plan).unwrap();
    assert!(!json.contains("abc123supersecret"));
    let reports = mapping(&plan, "reports.internal.example", "/reports");
    let auth = reports.settings.iter().find(|s| s.value.starts_with("Authorization")).unwrap();
    assert_eq!(auth.value, "Authorization [REDACTED]");
    assert_eq!(auth.effect, Effect::NotMigrated);
}

#[test]
fn im01_global_directives_are_classified() {
    let plan = fixture();
    let find = |n: &str| plan.global.iter().find(|s| s.directive == n).unwrap_or_else(|| panic!("{n}"));
    assert_eq!(find("stream").effect, Effect::NotMigrated);
    assert_eq!(find("map").effect, Effect::Automatic, "the $http_upgrade map only serves WebSocket upgrades");
    assert_eq!(find("events").effect, Effect::Automatic);
    assert!(plan.global.iter().any(|s| s.directive == "include" && s.value.contains("conf.d") && s.effect == Effect::NotMigrated));
    assert!(plan.global.iter().any(|s| s.directive == "include" && s.value.contains("mime.types") && s.effect == Effect::Automatic));
    assert_eq!(plan.digest.len(), 64);
}

#[test]
fn im01_bare_site_file_and_variants() {
    let plan = analyze(
        "server { listen 80; listen 443 ssl; server_name a.example.test; ssl_certificate /c.pem;
           if ($scheme = http) { return 301 https://$host$request_uri; }
           location /v1/ { proxy_pass http://b.example.test:8080/v2/; }
           location /x { proxy_pass http://$backend; }
           location /y { proxy_pass http://10.0.0.1:81; deny 10.9.0.0/16; }
         }",
    )
    .unwrap();
    let v1 = plan.mappings().find(|m| m.inbound.location == "/v1/").unwrap();
    assert_eq!(v1.inbound.scheme, "http+https");
    assert!(v1.route.force_https, "if ($scheme = http) return 301 https folds into Force HTTPS");
    assert!(v1.blockers.iter().any(|b| b.contains("rewrites")));
    let x = plan.mappings().find(|m| m.inbound.location == "/x").unwrap();
    assert!(x.blockers.iter().any(|b| b.contains("variables")));
    let y = plan.mappings().find(|m| m.inbound.location == "/y").unwrap();
    assert_eq!(y.status, Status::Ready, "{:?}", y.warnings);
    let pol = plan.policies.iter().find(|p| Some(&p.name) == y.route.policy.as_ref()).unwrap();
    assert_eq!(pol.deny_cidrs, vec!["10.9.0.0/16"]);
    assert!(pol.allow_cidrs.is_empty());
}

#[test]
fn im01_parse_errors_carry_the_line() {
    let e = analyze("http {\n server {\n  listen 80\n }\n}").unwrap_err();
    assert_eq!(e.line, 4);
}

#[test]
fn im01_time_and_size_units() {
    use rustgate_nginx_import::analyze::{parse_size, parse_time_ms};
    assert_eq!(parse_time_ms("30"), Some(30_000));
    assert_eq!(parse_time_ms("500ms"), Some(500));
    assert_eq!(parse_time_ms("1m30s"), Some(90_000));
    assert_eq!(parse_time_ms("2h"), Some(7_200_000));
    assert_eq!(parse_time_ms("x"), None);
    assert_eq!(parse_size("10m"), Some(10 * 1024 * 1024));
    assert_eq!(parse_size("512K"), Some(512 * 1024));
    assert_eq!(parse_size("100"), Some(100));
    assert_eq!(parse_size("abc"), None);
}

/// A location nginx protects with authentication must not become an open route:
/// RustGate can't enforce nginx auth, so such mappings are blocked, not just flagged.
#[test]
fn im01_authenticated_locations_are_blocked() {
    let plan = analyze(
        "http {
           auth_basic \"inherited\"; auth_basic_user_file /etc/nginx/htpasswd;
           server { listen 80; server_name basic.example.test;
             location /app/ { proxy_pass http://10.0.0.1:8080; }
             location /public/ { auth_basic off; proxy_pass http://10.0.0.1:8080; }
           }
           server { listen 80; server_name sub.example.test; auth_basic off;
             location /open/ { proxy_pass http://10.0.0.1:8080; }
             location /sso/ { auth_request /auth; proxy_pass http://10.0.0.1:8080; }
             location /sso-off/ { auth_request off; proxy_pass http://10.0.0.1:8080; }
             location /jwt/ { auth_jwt \"api\"; proxy_pass http://10.0.0.1:8080; }
           }
           server { listen 443 ssl; server_name mtls.example.test; ssl_certificate /c.pem; auth_basic off;
             ssl_client_certificate /ca.pem; ssl_verify_client on;
             location / { proxy_pass http://10.0.0.1:8080; }
           }
           server { listen 443 ssl; server_name opt.example.test; ssl_certificate /c.pem; auth_basic off; ssl_verify_client optional;
             location / { proxy_pass http://10.0.0.1:8080; }
           }
           server { listen 443 ssl; server_name nocert.example.test; ssl_certificate /c.pem; auth_basic off; ssl_verify_client off;
             location / { proxy_pass http://10.0.0.1:8080; }
           }
         }",
    )
    .unwrap();
    let blocked = |host: &str, loc: &str, needle: &str| {
        let m = mapping(&plan, host, loc);
        assert_eq!(m.status, Status::Blocked, "{host}{loc}: {:?}", m.blockers);
        assert!(m.blockers.iter().any(|b| b.contains(needle)), "{host}{loc}: {:?}", m.blockers);
    };
    let ready = |host: &str, loc: &str| {
        let m = mapping(&plan, host, loc);
        assert!(m.blockers.is_empty(), "{host}{loc}: {:?}", m.blockers);
    };
    blocked("basic.example.test", "/app/", "auth_basic");
    ready("basic.example.test", "/public/");
    ready("sub.example.test", "/open/");
    blocked("sub.example.test", "/sso/", "auth_request");
    ready("sub.example.test", "/sso-off/");
    blocked("sub.example.test", "/jwt/", "auth_jwt");
    let mtls = mapping(&plan, "mtls.example.test", "/");
    assert_eq!(mtls.blockers.len(), 1, "only the client-certificate check applies: {:?}", mtls.blockers);
    blocked("mtls.example.test", "/", "ssl_verify_client");
    blocked("opt.example.test", "/", "ssl_verify_client");
    ready("nocert.example.test", "/");
    // ssl_verify_client stays listed with the server's settings
    let srv = plan.servers.iter().find(|s| s.names.iter().any(|n| n == "mtls.example.test")).unwrap();
    assert!(
        srv.settings.iter().any(|s| s.directive == "ssl_verify_client"),
        "{:?}",
        srv.settings.iter().map(|s| &s.directive).collect::<Vec<_>>()
    );
    // the directive line is named so the operator can find it
    let m = mapping(&plan, "basic.example.test", "/app/");
    assert!(m.blockers.iter().any(|b| b.contains("line 2")), "{:?}", m.blockers);
}
