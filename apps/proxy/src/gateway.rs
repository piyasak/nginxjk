//! Pingora request path. Reads only the in-memory snapshot and health registry.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType};
use rustgate_contracts::snapshot::{parse_target, PoolSpec, RouteSpec};
use rustgate_domain::host::parse_request_host;
use rustgate_domain::netpolicy::check_destination;
use rustgate_domain::path::{strip_prefix, validate_request_path};
use rustgate_domain::policy::{evaluate_cidr, resolve_client_ip, CidrDecision};
use rustgate_domain::redact::redact_query;
use rustgate_domain::routing::RouteMatch;
use uuid::Uuid;

use crate::state::{Active, ProxyState};

pub struct Gateway {
    pub state: Arc<ProxyState>,
    pub upstream_ca: Option<Arc<Box<[pingora::tls::x509::X509]>>>,
}

pub struct Ctx {
    start: Instant,
    request_id: String,
    active: Option<Arc<Active>>,
    route: Option<RouteSpec>,
    pool: Option<PoolSpec>,
    target: Option<String>,
    client_ip: Option<IpAddr>,
    peer_trusted: bool,
    tls: bool,
    upgrade: bool,
    body_bytes: u64,
    error_status: Option<u16>,
}

fn header_str<'a>(req: &'a RequestHeader, name: &str) -> Option<&'a str> {
    req.headers.get(name).and_then(|v| v.to_str().ok())
}

const ACME_CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

async fn respond(session: &mut Session, ctx: &mut Ctx, status: u16, body: &str, extra: &[(&'static str, String)]) -> Result<bool> {
    let mut resp = ResponseHeader::build(status, Some(4))?;
    resp.insert_header("content-type", "text/plain; charset=utf-8")?;
    resp.insert_header("content-length", body.len().to_string())?;
    resp.insert_header("x-request-id", ctx.request_id.clone())?;
    resp.insert_header("cache-control", "no-store")?;
    for (k, v) in extra {
        resp.insert_header(*k, v.clone())?;
    }
    ctx.error_status = Some(status);
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from(body.to_owned())), true).await?;
    Ok(true)
}

fn http_error(status: u16, why: &'static str) -> Box<Error> {
    Error::explain(ErrorType::HTTPStatus(status), why)
}

impl Gateway {
    fn pick_target(&self, active: &Active, pool: &PoolSpec) -> Option<String> {
        let healthy: Vec<&str> = pool.targets.iter().map(|t| t.address.as_str()).filter(|a| self.state.is_healthy(pool.id, a)).collect();
        if healthy.is_empty() {
            return None;
        }
        let n = active.rr.get(&pool.id).map(|c| c.fetch_add(1, Ordering::Relaxed)).unwrap_or(0);
        Some(healthy[n % healthy.len()].to_string())
    }
}

#[async_trait]
impl ProxyHttp for Gateway {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx {
            start: Instant::now(),
            request_id: Uuid::new_v4().to_string(),
            active: None,
            route: None,
            pool: None,
            target: None,
            client_ip: None,
            peer_trusted: false,
            tls: false,
            upgrade: false,
            body_bytes: 0,
            error_status: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        ctx.tls = session.as_downstream().digest().and_then(|d| d.ssl_digest.as_ref()).is_some();
        // ACME HTTP-01 answers come before routing and redirects, so a certificate can be
        // issued for a site that is not live yet. Unknown tokens fall through to routing.
        if let Some(token) = session.req_header().uri.path().strip_prefix(ACME_CHALLENGE_PATH) {
            if let Some(answer) = self.state.acme_answer(token) {
                return respond(session, ctx, 200, &answer, &[]).await;
            }
        }
        let Some(active) = self.state.active.load_full() else {
            return respond(session, ctx, 503, "gateway not ready: no verified routing snapshot\n", &[]).await;
        };
        ctx.active = Some(active.clone());

        let req = session.req_header();
        let raw_host = req.uri.authority().map(|a| a.as_str().to_string()).or_else(|| header_str(req, "host").map(str::to_string));
        let path = req.uri.path().to_string();
        let query = req.uri.query().map(str::to_string);
        let upgrade = header_str(req, "upgrade").is_some();
        let content_length: Option<u64> = header_str(req, "content-length").and_then(|v| v.parse().ok());
        let xff = header_str(req, "x-forwarded-for").map(str::to_string);
        ctx.upgrade = upgrade;

        let Some(raw_host) = raw_host else {
            return respond(session, ctx, 400, "missing host\n", &[]).await;
        };
        let host = match parse_request_host(&raw_host) {
            Ok(h) => h,
            Err(_) => return respond(session, ctx, 400, "malformed host\n", &[]).await,
        };
        if validate_request_path(&path).is_err() {
            return respond(session, ctx, 400, "rejected request path\n", &[]).await;
        }
        let route = match active.compiled.index.lookup(&host, &path) {
            RouteMatch::Route(i) => active.compiled.snapshot.routes[i].clone(),
            RouteMatch::UnknownHost | RouteMatch::NoPrefix => {
                self.state.metrics.unmatched.fetch_add(1, Ordering::Relaxed);
                return respond(session, ctx, 404, "no route\n", &[]).await;
            }
        };
        ctx.route = Some(route.clone());

        if route.force_https && !ctx.tls {
            let mut loc = format!("https://{host}{path}");
            if let Some(q) = &query {
                loc.push('?');
                loc.push_str(q);
            }
            return respond(session, ctx, 308, "redirecting to https\n", &[("location", loc)]).await;
        }
        if upgrade && !route.websocket {
            return respond(session, ctx, 400, "upgrade not enabled for this route\n", &[]).await;
        }

        let settings = &active.compiled.snapshot.settings;
        let peer_ip = match session.client_addr().and_then(|a| a.as_inet()) {
            Some(a) => a.ip(),
            None => return respond(session, ctx, 400, "unsupported client address\n", &[]).await,
        };
        ctx.peer_trusted = settings.trusted_proxies.iter().any(|n| n.contains(&peer_ip));
        let client = resolve_client_ip(peer_ip, xff.as_deref(), &settings.trusted_proxies);
        ctx.client_ip = Some(client);

        if let Some(pid) = route.policy_id {
            if let Some(policy) = active.compiled.snapshot.policies.iter().find(|p| p.id == pid) {
                if evaluate_cidr(client, &policy.allow_cidrs, &policy.deny_cidrs) == CidrDecision::Deny {
                    return respond(session, ctx, 403, "forbidden by source policy\n", &[]).await;
                }
                if let (Some(rate), Some(burst)) = (policy.rate_per_sec, policy.burst) {
                    if !self.state.take_token(pid, client, rate, burst) {
                        return respond(session, ctx, 429, "rate limit exceeded\n", &[("retry-after", "1".into())]).await;
                    }
                }
            }
        }

        let pool = active.compiled.snapshot.pools.iter().find(|p| p.id == route.pool_id).cloned().expect("validated snapshot");
        if let Some(len) = content_length {
            if len > pool.max_body_bytes {
                return respond(session, ctx, 413, "request body too large\n", &[]).await;
            }
        }
        let Some(target) = self.pick_target(&active, &pool) else {
            return respond(session, ctx, 503, "no healthy upstream\n", &[]).await;
        };
        ctx.target = Some(target);
        ctx.pool = Some(pool);
        Ok(false)
    }

    async fn request_body_filter(&self, _session: &mut Session, body: &mut Option<Bytes>, _eos: bool, ctx: &mut Ctx) -> Result<()> {
        if let (Some(b), Some(pool)) = (body.as_ref(), ctx.pool.as_ref()) {
            ctx.body_bytes += b.len() as u64;
            if ctx.body_bytes > pool.max_body_bytes {
                return Err(http_error(413, "request body too large"));
            }
        }
        Ok(())
    }

    async fn upstream_peer(&self, _session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let (Some(active), Some(pool), Some(target)) = (ctx.active.as_ref(), ctx.pool.as_ref(), ctx.target.as_ref()) else {
            return Err(http_error(500, "no upstream selected"));
        };
        let (host, port) = parse_target(target).ok_or_else(|| http_error(502, "invalid target"))?;
        let settings = &active.compiled.snapshot.settings;
        // resolve at connection time, check every address, pin the first allowed one
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| http_error(502, "upstream name resolution failed"))?
                .collect(),
        };
        let addr = addrs
            .into_iter()
            .find(|a| check_destination(a.ip(), &settings.approved_networks, &settings.management_networks).is_ok())
            .ok_or_else(|| http_error(502, "upstream destination blocked by network policy"))?;
        let sni = pool.tls_server_name.clone().unwrap_or_else(|| host.clone());
        let mut peer = HttpPeer::new(addr, pool.tls, sni);
        let t = &pool.timeouts;
        peer.options.connection_timeout = Some(Duration::from_millis(t.connect_ms));
        peer.options.total_connection_timeout = Some(Duration::from_millis(t.connect_ms * 2));
        peer.options.read_timeout = Some(Duration::from_millis(if ctx.upgrade { t.upgrade_idle_ms } else { t.response_header_ms }));
        peer.options.write_timeout = Some(Duration::from_millis(t.response_header_ms));
        peer.options.idle_timeout = Some(Duration::from_secs(60));
        peer.options.verify_cert = true;
        peer.options.verify_hostname = true;
        if let Some(ca) = &self.upstream_ca {
            peer.options.ca = Some(ca.clone());
        }
        // Offer the X25519MLKEM768 hybrid first; classical groups stay as fallback
        // because upstream services are outside RustGate's control (D-020).
        peer.options.curves = Some(std::borrow::Cow::Borrowed(rustgate_pqtls::KxPolicy::PqPreferred.openssl_groups()));
        Ok(Box::new(peer))
    }

    fn fail_to_connect(&self, _session: &mut Session, _peer: &HttpPeer, _ctx: &mut Ctx, mut e: Box<Error>) -> Box<Error> {
        // never replay automatically; the client decides
        e.set_retry(false);
        e
    }

    async fn upstream_request_filter(&self, session: &mut Session, upstream: &mut RequestHeader, ctx: &mut Ctx) -> Result<()> {
        if let Some(route) = &ctx.route {
            if route.strip_prefix {
                let path = upstream.uri.path().to_string();
                let mut new = strip_prefix(&route.prefix, &path);
                if let Some(q) = upstream.uri.query() {
                    new.push('?');
                    new.push_str(q);
                }
                let uri: http::Uri = new.parse().map_err(|_| http_error(400, "invalid rewritten path"))?;
                upstream.set_uri(uri);
            }
        }
        let peer = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip().to_string());
        let incoming = header_str(session.req_header(), "x-forwarded-for").map(str::to_string);
        let xff = match (ctx.peer_trusted, incoming, peer) {
            (true, Some(chain), Some(p)) => format!("{chain}, {p}"),
            (_, _, Some(p)) => p,
            _ => ctx.client_ip.map(|c| c.to_string()).unwrap_or_default(),
        };
        upstream.insert_header("x-forwarded-for", xff)?;
        upstream.insert_header("x-forwarded-proto", if ctx.tls { "https" } else { "http" })?;
        if let Some(h) = header_str(session.req_header(), "host").map(str::to_string) {
            upstream.insert_header("x-forwarded-host", h)?;
        }
        upstream.insert_header("x-request-id", ctx.request_id.clone())?;
        Ok(())
    }

    async fn response_filter(&self, _session: &mut Session, resp: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        resp.insert_header("x-request-id", ctx.request_id.clone())?;
        Ok(())
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, ctx: &mut Ctx) -> FailToProxy {
        let code = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout | ErrorType::TLSHandshakeTimedout => {
                if matches!(e.esource(), pingora::ErrorSource::Downstream) {
                    0
                } else {
                    504
                }
            }
            ErrorType::ConnectRefused
            | ErrorType::ConnectNoRoute
            | ErrorType::ConnectError
            | ErrorType::TLSHandshakeFailure
            | ErrorType::InvalidCert
            | ErrorType::HandshakeError => 502,
            _ => match e.esource() {
                pingora::ErrorSource::Upstream => 502,
                pingora::ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    _ => 400,
                },
                _ => 500,
            },
        };
        if code > 0 {
            let body = match code {
                502 => "bad gateway: upstream connection failed\n",
                504 => "gateway timeout: upstream did not respond in time\n",
                413 => "request body too large\n",
                _ => "request failed\n",
            };
            let _ = respond(session, ctx, code, body, &[]).await;
        }
        ctx.error_status = Some(code);
        FailToProxy { error_code: code, can_reuse_downstream: false }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Ctx) {
        let status = session.response_written().map(|r| r.status.as_u16()).or(ctx.error_status).unwrap_or(0);
        let latency = ctx.start.elapsed().as_secs_f64() * 1000.0;
        if let Some(route) = &ctx.route {
            self.state.metrics.record(route.id, status, latency);
        }
        let req = session.req_header();
        let path = redact_query(&req.uri.to_string());
        let tls_group = session
            .digest()
            .and_then(|d| d.ssl_digest.as_ref())
            .and_then(|s| s.extension.get::<crate::tls::TlsGroup>())
            .map(|g| g.0.clone())
            .unwrap_or_else(|| "-".into());
        tracing::info!(
            target: "access",
            request_id = %ctx.request_id,
            method = %req.method,
            path = %path,
            route = ?ctx.route.as_ref().map(|r| r.id),
            upstream = ?ctx.target,
            client = ?ctx.client_ip,
            status,
            latency_ms = latency,
            tls_group = %tls_group,
            error = ?e.map(|e| e.etype().as_str()),
        );
    }
}
