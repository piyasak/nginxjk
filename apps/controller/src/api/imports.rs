//! nginx configuration import (IM-01).
//!
//! `analyze` is read-only: it parses the uploaded text (untrusted; never stored, never
//! followed to other files or resolved) and returns the in→out map with the gateway's
//! context. `apply` re-analyzes the same text server-side, checks the digest the user
//! reviewed and creates pools, policies and routes as drafts in one transaction.
//! Nothing is published: drafts still go through revision, approval and publish.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rustgate_contracts::snapshot::{parse_target, HealthSpec, TargetSpec, Timeouts, DEFAULT_MAX_BODY_BYTES};
use rustgate_domain::cert::san_covers;
use rustgate_domain::netpolicy::check_destination;
use rustgate_domain::roles::{Permission, ResourceScope};
use rustgate_nginx_import::{analyze, ImportPlan, Status};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::routes::gateway_or_default;
use crate::audit::Audit;
use crate::auth::{authorize, Principal};
use crate::error::{ApiError, ApiResult};
use crate::services::compile::{settings_of, GatewayRow};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(analyze_nginx)).routes(routes!(apply_nginx))
}

#[derive(Deserialize, ToSchema)]
pub struct AnalyzeNginx {
    pub gateway_id: Option<Uuid>,
    /// nginx configuration text (at most 1 MiB). Not stored.
    pub config: String,
}

#[derive(Deserialize, ToSchema)]
pub struct ApplyNginx {
    pub gateway_id: Option<Uuid>,
    /// The same configuration text that was analyzed.
    pub config: String,
    /// `digest` from the analysis the user reviewed.
    pub digest: String,
    /// Mapping keys to create routes for.
    pub mappings: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct CreatedRef {
    pub id: Uuid,
    pub name: String,
}

#[derive(Serialize, ToSchema)]
pub struct CreatedRoute {
    pub id: Uuid,
    pub key: String,
    pub host: String,
    pub prefix: String,
}

#[derive(Serialize, ToSchema)]
pub struct ApplyResult {
    pub digest: String,
    pub routes: Vec<CreatedRoute>,
    pub pools: Vec<CreatedRef>,
    pub policies: Vec<CreatedRef>,
}

fn run_analysis(config: &str) -> ApiResult<ImportPlan> {
    if config.trim().is_empty() {
        return Err(ApiError::invalid("config", "The file is empty"));
    }
    analyze(config).map_err(|e| ApiError::invalid("config", e.to_string()))
}

/// Add what only the controller knows: existing routes, certificates, approved
/// networks and names already taken on this gateway.
async fn enrich(state: &AppState, gw: &GatewayRow, plan: &mut ImportPlan) -> ApiResult<()> {
    let existing: BTreeSet<(String, String)> =
        sqlx::query_as::<_, (String, String)>("SELECT host, prefix FROM routes WHERE gateway_id = $1 AND archived_at IS NULL")
            .bind(gw.id)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    let certs: Vec<(Uuid, String, Vec<String>)> = sqlx::query_as(
        "SELECT c.id, c.name, v.sans FROM certificates c JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version
         WHERE c.gateway_id = $1 AND c.archived_at IS NULL AND v.not_after > now() ORDER BY v.not_after DESC",
    )
    .bind(gw.id)
    .fetch_all(&state.db)
    .await?;
    let mut taken_pools: BTreeSet<String> =
        sqlx::query_scalar::<_, String>("SELECT name FROM pools WHERE gateway_id = $1 AND archived_at IS NULL")
            .bind(gw.id)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    let mut taken_policies: BTreeSet<String> =
        sqlx::query_scalar::<_, String>("SELECT name FROM policies WHERE gateway_id = $1 AND archived_at IS NULL")
            .bind(gw.id)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    let settings = settings_of(gw);

    // rename pools and policies whose names are already in use
    let mut pool_names = BTreeMap::new();
    for p in plan.pools.iter_mut() {
        let new = unique_name(&p.name, &mut taken_pools);
        pool_names.insert(p.name.clone(), new.clone());
        p.name = new;
    }
    let mut policy_names = BTreeMap::new();
    for p in plan.policies.iter_mut() {
        let new = unique_name(&p.name, &mut taken_policies);
        policy_names.insert(p.name.clone(), new.clone());
        p.name = new;
    }
    // targets outside approved networks fail revision validation later; say so now
    let mut unapproved: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in &plan.pools {
        for t in &p.targets {
            if let Some(ip) = parse_target(t).and_then(|(h, _)| h.parse::<IpAddr>().ok()) {
                if let Err(e) = check_destination(ip, &settings.approved_networks, &settings.management_networks) {
                    unapproved.entry(p.name.clone()).or_default().push(format!("{t}: {e}"));
                }
            }
        }
    }
    for m in plan.mappings_mut() {
        if let Some(p) = m.route.pool.as_mut() {
            *p = pool_names.get(p.as_str()).cloned().unwrap_or_else(|| p.clone());
            if let Some(problems) = unapproved.get(p.as_str()) {
                m.warnings.push(format!(
                    "Not in an approved network yet: {}. Approve it under Settings → Gateway networks before publishing",
                    problems
                        .iter()
                        .map(|x| x.split(':').next().unwrap_or(x).to_string())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        if let Some(p) = m.route.policy.as_mut() {
            *p = policy_names.get(p.as_str()).cloned().unwrap_or_else(|| p.clone());
        }
        if let (Some(host), Some(prefix)) = (&m.route.host, &m.route.prefix) {
            if existing.contains(&(host.clone(), prefix.clone())) {
                m.blockers.push(format!("A route for {host}{prefix} already exists on this gateway"));
            }
            if let Some(tls) = m.tls.as_mut() {
                match certs.iter().find(|(_, _, sans)| sans.iter().any(|s| san_covers(s, host))) {
                    Some((id, name, _)) => {
                        tls.certificate_id = Some(id.to_string());
                        tls.certificate_name = Some(name.clone());
                    }
                    None => m.warnings.push(format!(
                        "No certificate for {host} yet. Upload one under Certificates{}; until then the route serves HTTP only",
                        tls.certificate_path.as_deref().map(|p| format!(" (nginx used {p})")).unwrap_or_default()
                    )),
                }
            }
        }
        m.finalize();
    }
    plan.recount();
    Ok(())
}

fn unique_name(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut i = 2;
    loop {
        let n = format!("{base}-{i}");
        if used.insert(n.clone()) {
            return n;
        }
        i += 1;
    }
}

#[utoipa::path(post, path = "/api/v1/imports/nginx/analyze", tag = "imports", request_body = AnalyzeNginx,
    responses((status = 200, body = ImportPlan), (status = 422, body = crate::error::ErrorBody)))]
pub async fn analyze_nginx(State(state): State<AppState>, p: Principal, Json(req): Json<AnalyzeNginx>) -> ApiResult<Json<ImportPlan>> {
    let gw = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "imports.nginx.analyze", "import", None).await?;
    let mut plan = run_analysis(&req.config)?;
    enrich(&state, &gw, &mut plan).await?;
    Ok(Json(plan))
}

#[utoipa::path(post, path = "/api/v1/imports/nginx/apply", tag = "imports", request_body = ApplyNginx,
    responses((status = 201, body = ApplyResult), (status = 409, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn apply_nginx(State(state): State<AppState>, p: Principal, Json(req): Json<ApplyNginx>) -> ApiResult<Response> {
    let gw = gateway_or_default(&state, req.gateway_id).await?;
    authorize(&state, &p, Permission::SaveRouteDraft, ResourceScope::gateway(gw.id), "imports.nginx.apply", "import", None).await?;
    let mut plan = run_analysis(&req.config)?;
    if plan.digest != req.digest {
        return Err(ApiError::conflict("import_changed", "The configuration differs from the one you reviewed. Analyze it again"));
    }
    enrich(&state, &gw, &mut plan).await?;
    if req.mappings.is_empty() {
        return Err(ApiError::invalid("mappings", "Select at least one route to import"));
    }
    let wanted: BTreeSet<&str> = req.mappings.iter().map(String::as_str).collect();
    let selected: Vec<_> = plan.mappings().filter(|m| wanted.contains(m.key.as_str())).collect();
    if selected.len() != wanted.len() {
        return Err(ApiError::invalid("mappings", "Unknown mapping key; analyze the file again"));
    }
    if let Some(b) = selected.iter().find(|m| m.status == Status::Blocked) {
        return Err(ApiError::conflict("import_blocked", format!("{} can't be imported: {}", b.key, b.blockers.join("; "))));
    }
    let pool_names: BTreeSet<&str> = selected.iter().filter_map(|m| m.route.pool.as_deref()).collect();
    let policy_names: BTreeSet<&str> = selected.iter().filter_map(|m| m.route.policy.as_deref()).collect();
    // validate everything before writing anything
    for pool in plan.pools.iter().filter(|x| pool_names.contains(x.name.as_str())) {
        let t =
            Timeouts { connect_ms: pool.connect_ms, response_header_ms: pool.response_header_ms, upgrade_idle_ms: pool.upgrade_idle_ms };
        let body = pool.max_body_bytes.unwrap_or(DEFAULT_MAX_BODY_BYTES) as i64;
        crate::api::pools::validate_pool(&pool.name, "static", &pool.targets, &HealthSpec::default(), &t, body)?;
    }
    for pol in plan.policies.iter().filter(|x| policy_names.contains(x.name.as_str())) {
        crate::api::policies::validate(&pol.name, &pol.allow_cidrs, &pol.deny_cidrs, pol.rate_per_sec, pol.burst)?;
    }

    let mut tx = state.db.begin().await?;
    let audit_details = |kind: &str| json!({"source": "nginx_import", "digest": plan.digest, "kind": kind});
    let mut pool_ids = BTreeMap::new();
    let mut created_pools = vec![];
    for pool in plan.pools.iter().filter(|x| pool_names.contains(x.name.as_str())) {
        let id = Uuid::new_v4();
        let t =
            Timeouts { connect_ms: pool.connect_ms, response_header_ms: pool.response_header_ms, upgrade_idle_ms: pool.upgrade_idle_ms };
        let targets: Vec<TargetSpec> = pool.targets.iter().map(|a| TargetSpec { address: a.clone() }).collect();
        let r = sqlx::query(
            "INSERT INTO pools (id, gateway_id, name, kind, targets, tls, tls_server_name, health, timeouts, max_body_bytes) VALUES ($1,$2,$3,'static',$4,$5,$6,$7,$8,$9)",
        )
        .bind(id)
        .bind(gw.id)
        .bind(&pool.name)
        .bind(json!(targets))
        .bind(pool.tls)
        .bind(&pool.tls_server_name)
        .bind(json!(HealthSpec::default()))
        .bind(json!(t))
        .bind(pool.max_body_bytes.unwrap_or(DEFAULT_MAX_BODY_BYTES) as i64)
        .execute(&mut *tx)
        .await;
        unique_violation(r, || format!("A pool named {} was created meanwhile. Analyze again", pool.name))?;
        Audit::new("pools.create", "pool", "succeeded")
            .actor(p.user_id, &p.username)
            .resource(id)
            .details(json!({"name": pool.name, "targets": targets, "import": audit_details("pool")}))
            .write(&mut *tx)
            .await?;
        pool_ids.insert(pool.name.clone(), id);
        created_pools.push(CreatedRef { id, name: pool.name.clone() });
    }
    let mut policy_ids = BTreeMap::new();
    let mut created_policies = vec![];
    for pol in plan.policies.iter().filter(|x| policy_names.contains(x.name.as_str())) {
        let id = Uuid::new_v4();
        let r = sqlx::query(
            "INSERT INTO policies (id, gateway_id, name, allow_cidrs, deny_cidrs, rate_per_sec, burst) VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(id)
        .bind(gw.id)
        .bind(&pol.name)
        .bind(&pol.allow_cidrs)
        .bind(&pol.deny_cidrs)
        .bind(pol.rate_per_sec)
        .bind(pol.burst)
        .execute(&mut *tx)
        .await;
        unique_violation(r, || format!("A policy named {} was created meanwhile. Analyze again", pol.name))?;
        Audit::new("policies.create", "policy", "succeeded")
            .actor(p.user_id, &p.username)
            .resource(id)
            .details(json!({"name": pol.name, "allow": pol.allow_cidrs, "deny": pol.deny_cidrs, "rate": pol.rate_per_sec, "burst": pol.burst, "import": audit_details("policy")}))
            .write(&mut *tx)
            .await?;
        policy_ids.insert(pol.name.clone(), id);
        created_policies.push(CreatedRef { id, name: pol.name.clone() });
    }
    let mut created_routes = vec![];
    for m in &selected {
        let (Some(host), Some(prefix), Some(pool)) = (&m.route.host, &m.route.prefix, &m.route.pool) else {
            return Err(ApiError::conflict("import_blocked", format!("{} is incomplete", m.key)));
        };
        let id = Uuid::new_v4();
        let cert = m.tls.as_ref().and_then(|t| t.certificate_id.as_deref()).and_then(|s| s.parse::<Uuid>().ok());
        let r = sqlx::query(
            "INSERT INTO routes (id, gateway_id, host, prefix, pool_id, policy_id, certificate_id, strip_prefix, websocket, force_https, created_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(id)
        .bind(gw.id)
        .bind(host)
        .bind(prefix)
        .bind(pool_ids[pool])
        .bind(m.route.policy.as_ref().map(|n| policy_ids[n]))
        .bind(cert)
        .bind(m.route.strip_prefix)
        .bind(m.route.websocket)
        // Force HTTPS without a certificate would redirect clients to a host with no TLS
        .bind(m.route.force_https && cert.is_some())
        .bind(p.user_id)
        .execute(&mut *tx)
        .await;
        unique_violation(r, || format!("A route for {host}{prefix} was created meanwhile. Analyze again"))?;
        Audit::new("routes.create", "route", "succeeded")
            .actor(p.user_id, &p.username)
            .resource(id)
            .details(json!({"host": host, "prefix": prefix, "import": audit_details("route")}))
            .scope(json!({"gateway_id": gw.id}))
            .write(&mut *tx)
            .await?;
        created_routes.push(CreatedRoute { id, key: m.key.clone(), host: host.clone(), prefix: prefix.clone() });
    }
    Audit::new("imports.nginx.apply", "import", "succeeded")
        .actor(p.user_id, &p.username)
        .details(json!({"digest": plan.digest, "routes": created_routes.len(), "pools": created_pools.len(), "policies": created_policies.len()}))
        .scope(json!({"gateway_id": gw.id}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("routes", None);
    state.publish("pools", None);
    let result = ApplyResult { digest: plan.digest.clone(), routes: created_routes, pools: created_pools, policies: created_policies };
    Ok((StatusCode::CREATED, Json(result)).into_response())
}

fn unique_violation(r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>, msg: impl FnOnce() -> String) -> ApiResult<()> {
    match r {
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23505") => Err(ApiError::conflict("import_conflict", msg())),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(()),
    }
}
