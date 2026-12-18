//! Security operations: event search, alerts, rules, incidents, webhooks and
//! delivery status (SOC-01..SOC-06). Event content is untrusted and returned as data.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use rustgate_contracts::events::IngestResult;
use rustgate_domain::incident::{check_transition, IncidentState};
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::{created, decode_cursor, encode_cursor, Page};
use crate::audit::Audit;
use crate::auth::{authorize, authorize_global, Principal};
use crate::error::{ApiError, ApiResult};
use crate::services::notifier::check_webhook_url;
use crate::services::soc::{ingest, IngestContext};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(search_events))
        .routes(routes!(get_event))
        .routes(routes!(demo_events))
        .routes(routes!(list_alerts))
        .routes(routes!(get_alert))
        .routes(routes!(update_alert))
        .routes(routes!(list_rules))
        .routes(routes!(list_incidents, create_incident))
        .routes(routes!(get_incident))
        .routes(routes!(transition_incident))
        .routes(routes!(add_incident_note))
        .routes(routes!(link_incident_alert))
        .routes(routes!(list_webhooks, create_webhook))
        .routes(routes!(update_webhook))
        .routes(routes!(list_deliveries))
        .routes(routes!(retry_delivery))
        .routes(routes!(soc_metrics))
}

/// Events/alerts visible to the principal: `None` = all clusters (global grant).
fn cluster_filter(p: &Principal) -> ApiResult<Option<Vec<Uuid>>> {
    match p.event_clusters() {
        None => Ok(None),
        Some(v) if v.is_empty() => Err(ApiError::forbidden()),
        Some(v) => Ok(Some(v)),
    }
}

async fn require_events(state: &AppState, p: &Principal) -> ApiResult<Option<Vec<Uuid>>> {
    match cluster_filter(p) {
        Ok(f) => Ok(f),
        Err(e) => {
            authorize_global(state, p, Permission::ReadEvents, "events.search", "event").await?;
            Err(e)
        }
    }
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Event {
    pub id: Uuid,
    pub source_id: String,
    pub event_id: String,
    pub observed_at: chrono::DateTime<chrono::Utc>,
    pub received_at: chrono::DateTime<chrono::Utc>,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub node: Option<String>,
    pub route_id: Option<Uuid>,
    pub request_id: Option<String>,
    pub kind: String,
    pub source: String,
    pub severity: String,
    pub simulated: bool,
    pub late: bool,
    #[schema(value_type = Object)]
    pub attributes: Value,
}

const EVENT_COLUMNS: &str =
    "id, source_id, event_id, observed_at, received_at, cluster_id, service_id, node, route_id, request_id, kind, source, severity, simulated, late, attributes";

#[derive(Deserialize, utoipa::IntoParams)]
pub struct EventQuery {
    pub from: Option<chrono::DateTime<chrono::Utc>>,
    pub to: Option<chrono::DateTime<chrono::Utc>>,
    pub kind: Option<String>,
    pub source: Option<String>,
    pub severity: Option<String>,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub route_id: Option<Uuid>,
    pub request_id: Option<String>,
    pub node: Option<String>,
    /// Case-insensitive substring match on the redacted attributes.
    pub q: Option<String>,
    pub include_simulated: Option<bool>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/events", tag = "soc", params(EventQuery), responses((status = 200, body = Page<Event>)))]
pub async fn search_events(State(state): State<AppState>, p: Principal, Query(q): Query<EventQuery>) -> ApiResult<Json<Page<Event>>> {
    let scope = require_events(&state, &p).await?;
    if let (Some(s), Some(c)) = (&scope, q.cluster_id) {
        if !s.contains(&c) {
            authorize(&state, &p, Permission::ReadEvents, ResourceScope::cluster(c), "events.search", "cluster", Some(c.to_string()))
                .await?;
        }
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let to = q.to.unwrap_or_else(|| state.clock.now() + chrono::Duration::minutes(5));
    let from = q.from.unwrap_or(to - chrono::Duration::hours(24));
    if to - from > chrono::Duration::days(31) {
        return Err(ApiError::invalid("from", "search window is limited to 31 days"));
    }
    let (ct, cid) = match q.cursor.as_deref().and_then(decode_cursor) {
        Some((t, id)) => (Some(t), id.parse::<Uuid>().ok()),
        None => (None, None),
    };
    let like = q.q.as_ref().map(|s| format!("%{}%", s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")));
    let rows: Vec<Event> = sqlx::query_as(&format!(
        "SELECT {EVENT_COLUMNS} FROM events WHERE observed_at >= $1 AND observed_at < $2
           AND ($3::timestamptz IS NULL OR (observed_at, id) < ($3, $4))
           AND ($5::text IS NULL OR kind = $5) AND ($6::text IS NULL OR source = $6) AND ($7::text IS NULL OR severity = $7)
           AND ($8::uuid IS NULL OR cluster_id = $8) AND ($9::uuid IS NULL OR service_id = $9) AND ($10::uuid IS NULL OR route_id = $10)
           AND ($11::text IS NULL OR request_id = $11) AND ($12::text IS NULL OR node = $12)
           AND ($13::text IS NULL OR attributes::text ILIKE $13)
           AND ($14 OR NOT simulated)
           AND ($15::uuid[] IS NULL OR cluster_id = ANY($15))
         ORDER BY observed_at DESC, id DESC LIMIT $16"
    ))
    .bind(from)
    .bind(to)
    .bind(ct)
    .bind(cid.unwrap_or(Uuid::max()))
    .bind(&q.kind)
    .bind(&q.source)
    .bind(&q.severity)
    .bind(q.cluster_id)
    .bind(q.service_id)
    .bind(q.route_id)
    .bind(&q.request_id)
    .bind(&q.node)
    .bind(&like)
    .bind(q.include_simulated.unwrap_or(state.cfg.demo()))
    .bind(&scope)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let mut items = rows;
    let next = if items.len() as i64 > limit {
        items.truncate(limit as usize);
        items.last().map(|e| encode_cursor(e.observed_at, &e.id.to_string()))
    } else {
        None
    };
    Ok(Json(Page { items, next_cursor: next }))
}

#[utoipa::path(get, path = "/api/v1/events/{id}", tag = "soc", params(("id" = Uuid, Path)), responses((status = 200, body = Event)))]
pub async fn get_event(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<Event>> {
    let scope = require_events(&state, &p).await?;
    let e: Event = sqlx::query_as(&format!("SELECT {EVENT_COLUMNS} FROM events WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("event"))?;
    if let Some(s) = scope {
        if !e.cluster_id.map(|c| s.contains(&c)).unwrap_or(false) {
            return Err(ApiError::not_found("event"));
        }
    }
    Ok(Json(e))
}

/// Demo request: explicit simulated events, or none for the built-in scenario.
#[derive(Deserialize, ToSchema, Default)]
pub struct DemoEvents {
    #[serde(default)]
    pub events: Vec<rustgate_contracts::events::EventEnvelope>,
}

/// Built-in demo scenario: a shell in a container (RUN-01) and a burst of failed logins
/// (AUTH-01) from a documentation address. Every event is labelled simulated.
pub fn demo_scenario(now: chrono::DateTime<chrono::Utc>, cluster_id: Option<Uuid>) -> Vec<rustgate_contracts::events::EventEnvelope> {
    use rustgate_contracts::events::EventEnvelope;
    let run = Uuid::new_v4().simple().to_string();
    let mut out = vec![EventEnvelope {
        source_id: "demo:scenario".into(),
        event_id: format!("{run}-shell"),
        observed_at: now,
        cluster_id,
        service_id: None,
        node: Some("demo-worker-1".into()),
        route_id: None,
        request_id: None,
        kind: "runtime.unexpected_shell".into(),
        source: "falco".into(),
        severity: Some("critical".into()),
        simulated: true,
        attributes: json!({
            "rule": "Terminal shell in container",
            "container_id": "demo0000c1",
            "container_name": "demo_web.1",
            "process": "sh",
            "user": "root",
            "cmdline": "sh -c export API_TOKEN=demo-not-a-real-secret",
        }),
    }];
    for i in 0..12 {
        out.push(EventEnvelope {
            source_id: "demo:scenario".into(),
            event_id: format!("{run}-auth-{i}"),
            observed_at: now - chrono::Duration::seconds(60 - i * 4),
            cluster_id,
            service_id: None,
            node: None,
            route_id: None,
            request_id: None,
            kind: "auth.login_failed".into(),
            source: "audit".into(),
            severity: Some("medium".into()),
            simulated: true,
            attributes: json!({"source_ip": "198.51.100.23", "username": "admin"}),
        });
    }
    out
}

/// Demo profile only: ingest simulated events, labelled `simulated` everywhere. An empty
/// request runs the built-in scenario against the first simulated cluster, if any.
#[utoipa::path(post, path = "/api/v1/demo/events", tag = "soc", request_body = DemoEvents, responses((status = 200, body = IngestResult)))]
pub async fn demo_events(State(state): State<AppState>, p: Principal, Json(req): Json<DemoEvents>) -> ApiResult<Json<IngestResult>> {
    if !state.cfg.demo() {
        return Err(ApiError::not_found("endpoint"));
    }
    authorize_global(&state, &p, Permission::ManageSystem, "demo.events", "event").await?;
    if req.events.len() > rustgate_contracts::events::MAX_BATCH {
        return Err(ApiError::invalid("events", "batch too large"));
    }
    let events = if req.events.is_empty() {
        let cluster: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM clusters WHERE simulated ORDER BY created_at LIMIT 1").fetch_optional(&state.db).await?;
        demo_scenario(state.clock.now(), cluster.map(|c| c.0))
    } else {
        req.events
    };
    Ok(Json(ingest(&state, events, IngestContext { demo: true, ..Default::default() }).await?))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Alert {
    pub id: Uuid,
    pub rule_id: String,
    pub rule_version: i32,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub route_id: Option<Uuid>,
    pub entity: String,
    pub group_key: String,
    pub severity: String,
    pub title: String,
    pub status: String,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub earliest_event_at: Option<chrono::DateTime<chrono::Utc>>,
    pub detected_at: chrono::DateTime<chrono::Utc>,
    pub count: i64,
    pub simulated: bool,
    pub notifications_suppressed: bool,
    pub version: i64,
    /// Seconds from earliest evidence to detection.
    pub detection_latency_secs: Option<f64>,
}

const ALERT_COLUMNS: &str =
    "id, rule_id, rule_version, cluster_id, service_id, route_id, entity, group_key, severity, title, status, first_seen, last_seen,
    earliest_event_at, detected_at, count, simulated, notifications_suppressed, version,
    EXTRACT(EPOCH FROM (detected_at - earliest_event_at))::float8 AS detection_latency_secs";

#[derive(Deserialize, utoipa::IntoParams)]
pub struct AlertQuery {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub rule_id: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/alerts", tag = "soc", params(AlertQuery), responses((status = 200, body = Vec<Alert>)))]
pub async fn list_alerts(State(state): State<AppState>, p: Principal, Query(q): Query<AlertQuery>) -> ApiResult<Json<Vec<Alert>>> {
    let scope = require_events(&state, &p).await?;
    let rows = sqlx::query_as(&format!(
        "SELECT {ALERT_COLUMNS} FROM alerts WHERE ($1::text IS NULL OR status = $1) AND ($2::text IS NULL OR severity = $2)
           AND ($3::text IS NULL OR rule_id = $3) AND ($4::uuid[] IS NULL OR cluster_id = ANY($4))
         ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
                  CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, detected_at DESC LIMIT 500"
    ))
    .bind(&q.status)
    .bind(&q.severity)
    .bind(&q.rule_id)
    .bind(&scope)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Serialize, ToSchema)]
pub struct AlertDetail {
    #[serde(flatten)]
    pub alert: Alert,
    pub evidence: Vec<Event>,
    pub incidents: Vec<Uuid>,
}

async fn load_alert(state: &AppState, p: &Principal, id: Uuid) -> ApiResult<Alert> {
    let scope = require_events(state, p).await?;
    let a: Alert = sqlx::query_as(&format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("alert"))?;
    if let Some(s) = scope {
        if !a.cluster_id.map(|c| s.contains(&c)).unwrap_or(false) {
            return Err(ApiError::not_found("alert"));
        }
    }
    Ok(a)
}

#[utoipa::path(get, path = "/api/v1/alerts/{id}", tag = "soc", params(("id" = Uuid, Path)), responses((status = 200, body = AlertDetail)))]
pub async fn get_alert(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<AlertDetail>> {
    let alert = load_alert(&state, &p, id).await?;
    let evidence: Vec<Event> = sqlx::query_as(&format!(
        "SELECT {} FROM events e JOIN alert_evidence ae ON ae.event_pk = e.id WHERE ae.alert_id = $1 ORDER BY e.observed_at DESC LIMIT 200",
        EVENT_COLUMNS.split(", ").map(|c| format!("e.{c}")).collect::<Vec<_>>().join(", ")
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let incidents: Vec<(Uuid,)> =
        sqlx::query_as("SELECT incident_id FROM incident_alerts WHERE alert_id = $1").bind(id).fetch_all(&state.db).await?;
    Ok(Json(AlertDetail { alert, evidence, incidents: incidents.into_iter().map(|r| r.0).collect() }))
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateAlert {
    /// acknowledged or closed
    pub status: Option<String>,
    pub notifications_suppressed: Option<bool>,
}

#[utoipa::path(patch, path = "/api/v1/alerts/{id}", tag = "soc", request_body = UpdateAlert, params(("id" = Uuid, Path)), responses((status = 200, body = Alert)))]
pub async fn update_alert(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateAlert>,
) -> ApiResult<Json<Alert>> {
    let a = load_alert(&state, &p, id).await?;
    let scope = a.cluster_id.map(ResourceScope::cluster).unwrap_or_else(ResourceScope::global);
    authorize(&state, &p, Permission::ManageIncidents, scope, "alerts.update", "alert", Some(id.to_string())).await?;
    if let Some(s) = &req.status {
        if !matches!(s.as_str(), "acknowledged" | "closed" | "open") {
            return Err(ApiError::invalid("status", "open, acknowledged or closed"));
        }
    }
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE alerts SET status = COALESCE($2, status), notifications_suppressed = COALESCE($3, notifications_suppressed), version = version + 1 WHERE id = $1",
    )
    .bind(id)
    .bind(&req.status)
    .bind(req.notifications_suppressed)
    .execute(&mut *tx)
    .await?;
    Audit::new("alerts.update", "alert", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"status": req.status, "notifications_suppressed": req.notifications_suppressed}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("alerts", Some(id.to_string()));
    Ok(Json(load_alert(&state, &p, id).await?))
}

#[derive(Serialize, ToSchema)]
pub struct Rule {
    pub id: String,
    pub version: i32,
    pub title: String,
    pub severity: String,
    pub condition: String,
    pub action: String,
    pub enabled: bool,
    pub open_alerts: i64,
}

#[utoipa::path(get, path = "/api/v1/rules", tag = "soc", responses((status = 200, body = Vec<Rule>)))]
pub async fn list_rules(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Rule>>> {
    require_events(&state, &p).await?;
    let counts: Vec<(String, i64)> =
        sqlx::query_as("SELECT rule_id, COUNT(*) FROM alerts WHERE status <> 'closed' GROUP BY rule_id").fetch_all(&state.db).await?;
    Ok(Json(
        rustgate_rules::catalog(&state.rules)
            .into_iter()
            .map(|r| Rule {
                open_alerts: counts.iter().find(|c| c.0 == r.id).map(|c| c.1).unwrap_or(0),
                id: r.id.into(),
                version: r.version,
                title: r.title.into(),
                severity: r.severity.into(),
                condition: r.condition,
                action: r.action.into(),
                enabled: true,
            })
            .collect(),
    ))
}

// ------------------------------------------------------------------ incidents (SOC-04)

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub title: String,
    pub severity: String,
    pub state: String,
    pub owner: Option<Uuid>,
    pub owner_name: Option<String>,
    pub resolution: Option<String>,
    pub outcome: Option<String>,
    pub cluster_id: Option<Uuid>,
    pub created_by: Uuid,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub resolved_at: Option<chrono::DateTime<chrono::Utc>>,
    pub closed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub version: i64,
    pub alert_count: i64,
}

const INCIDENT_SELECT: &str =
    "SELECT i.id, i.title, i.severity, i.state, i.owner, u.username AS owner_name, i.resolution, i.outcome, i.cluster_id,
    i.created_by, i.created_at, i.resolved_at, i.closed_at, i.version,
    (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.id) AS alert_count
    FROM incidents i LEFT JOIN users u ON u.id = i.owner";

fn require_incidents_view(p: &Principal) -> bool {
    rustgate_domain::roles::has_anywhere(&p.grants, Permission::ViewIncidents)
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct IncidentQuery {
    pub state: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/incidents", tag = "soc", params(IncidentQuery), responses((status = 200, body = Vec<Incident>)))]
pub async fn list_incidents(State(state): State<AppState>, p: Principal, Query(q): Query<IncidentQuery>) -> ApiResult<Json<Vec<Incident>>> {
    if !require_incidents_view(&p) {
        authorize_global(&state, &p, Permission::ViewIncidents, "incidents.list", "incident").await?;
    }
    let rows: Vec<Incident> =
        sqlx::query_as(&format!("{INCIDENT_SELECT} WHERE ($1::text IS NULL OR i.state = $1) ORDER BY i.created_at DESC LIMIT 500"))
            .bind(&q.state)
            .fetch_all(&state.db)
            .await?;
    Ok(Json(
        rows.into_iter()
            .filter(|i| {
                p.allowed(Permission::ViewIncidents, &i.cluster_id.map(ResourceScope::cluster).unwrap_or_else(ResourceScope::global))
            })
            .collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateIncident {
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub alert_ids: Vec<Uuid>,
    pub owner: Option<Uuid>,
}

#[utoipa::path(post, path = "/api/v1/incidents", tag = "soc", request_body = CreateIncident, responses((status = 201, body = IncidentDetail)))]
pub async fn create_incident(State(state): State<AppState>, p: Principal, Json(req): Json<CreateIncident>) -> ApiResult<Response> {
    let title = req.title.trim();
    if title.is_empty() || title.len() > 200 {
        return Err(ApiError::invalid("title", "1-200 characters"));
    }
    if !rustgate_contracts::events::SEVERITIES.contains(&req.severity.as_str()) {
        return Err(ApiError::invalid("severity", "info, low, medium, high or critical"));
    }
    // Cluster scope comes from linked alerts; mixed clusters need a global grant.
    let clusters: Vec<(Option<Uuid>,)> =
        sqlx::query_as("SELECT DISTINCT cluster_id FROM alerts WHERE id = ANY($1)").bind(&req.alert_ids).fetch_all(&state.db).await?;
    let cluster = if clusters.len() == 1 { clusters[0].0 } else { None };
    let scope = cluster.map(ResourceScope::cluster).unwrap_or_else(ResourceScope::global);
    authorize(&state, &p, Permission::ManageIncidents, scope, "incidents.create", "incident", None).await?;
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO incidents (id, title, severity, state, owner, cluster_id, created_by) VALUES ($1,$2,$3,'new',$4,$5,$6)")
        .bind(id)
        .bind(title)
        .bind(&req.severity)
        .bind(req.owner)
        .bind(cluster)
        .bind(p.user_id)
        .execute(&mut *tx)
        .await?;
    for a in &req.alert_ids {
        sqlx::query("INSERT INTO incident_alerts (incident_id, alert_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
            .bind(id)
            .bind(a)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("INSERT INTO incident_history (incident_id, actor, kind, to_state, details) VALUES ($1,$2,'created','new',$3)")
        .bind(id)
        .bind(p.user_id)
        .bind(json!({"alert_ids": req.alert_ids, "owner": req.owner}))
        .execute(&mut *tx)
        .await?;
    Audit::new("incidents.create", "incident", "succeeded").actor(p.user_id, &p.username).resource(id).write(&mut *tx).await?;
    tx.commit().await?;
    state.publish("incidents", Some(id.to_string()));
    Ok(created(incident_detail(&state, id).await?))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct IncidentHistory {
    pub id: i64,
    pub actor: Option<Uuid>,
    pub actor_name: Option<String>,
    pub event_time: chrono::DateTime<chrono::Utc>,
    pub kind: String,
    pub from_state: Option<String>,
    pub to_state: Option<String>,
    pub note: Option<String>,
    #[schema(value_type = Object)]
    pub details: Value,
}

#[derive(Serialize, ToSchema)]
pub struct IncidentDetail {
    #[serde(flatten)]
    pub incident: Incident,
    pub alerts: Vec<Alert>,
    pub history: Vec<IncidentHistory>,
}

async fn load_incident(state: &AppState, id: Uuid) -> ApiResult<Incident> {
    sqlx::query_as(&format!("{INCIDENT_SELECT} WHERE i.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("incident"))
}

async fn incident_detail(state: &AppState, id: Uuid) -> ApiResult<IncidentDetail> {
    let incident = load_incident(state, id).await?;
    let alerts = sqlx::query_as(&format!(
        "SELECT {ALERT_COLUMNS} FROM alerts WHERE id IN (SELECT alert_id FROM incident_alerts WHERE incident_id = $1) ORDER BY detected_at"
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let history = sqlx::query_as(
        "SELECT h.id, h.actor, u.username AS actor_name, h.event_time, h.kind, h.from_state, h.to_state, h.note, h.details
         FROM incident_history h LEFT JOIN users u ON u.id = h.actor WHERE h.incident_id = $1 ORDER BY h.id",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(IncidentDetail { incident, alerts, history })
}

fn incident_scope(i: &Incident) -> ResourceScope {
    i.cluster_id.map(ResourceScope::cluster).unwrap_or_else(ResourceScope::global)
}

#[utoipa::path(get, path = "/api/v1/incidents/{id}", tag = "soc", params(("id" = Uuid, Path)), responses((status = 200, body = IncidentDetail)))]
pub async fn get_incident(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<IncidentDetail>> {
    let d = incident_detail(&state, id).await?;
    authorize(&state, &p, Permission::ViewIncidents, incident_scope(&d.incident), "incidents.get", "incident", Some(id.to_string()))
        .await?;
    Ok(Json(d))
}

#[derive(Deserialize, ToSchema)]
pub struct TransitionIncident {
    /// triaged, investigating, resolved, closed
    pub to: String,
    pub reason: Option<String>,
    /// e.g. true_positive, false_positive, benign
    pub outcome: Option<String>,
    pub owner: Option<Uuid>,
    /// Optimistic concurrency: the incident version shown to the user.
    pub expected_version: i64,
}

#[utoipa::path(post, path = "/api/v1/incidents/{id}/transition", tag = "soc", request_body = TransitionIncident, params(("id" = Uuid, Path)),
    responses((status = 200, body = IncidentDetail), (status = 409, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn transition_incident(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<TransitionIncident>,
) -> ApiResult<Json<IncidentDetail>> {
    let i = load_incident(&state, id).await?;
    authorize(&state, &p, Permission::ManageIncidents, incident_scope(&i), "incidents.transition", "incident", Some(id.to_string()))
        .await?;
    let from = IncidentState::parse(&i.state).ok_or_else(ApiError::internal)?;
    let to = IncidentState::parse(&req.to).ok_or_else(|| ApiError::invalid("to", "unknown state"))?;
    if let Err(e) = check_transition(from, to, req.reason.as_deref()) {
        return Err(match e {
            rustgate_domain::incident::TransitionError::ReasonRequired => ApiError::invalid("reason", e.to_string()),
            _ => ApiError::conflict("invalid_transition", e.to_string()),
        });
    }
    let reason = req.reason.as_deref().map(|r| r.trim().chars().take(2000).collect::<String>());
    let mut tx = state.db.begin().await?;
    let res = sqlx::query(
        "UPDATE incidents SET state = $2, version = version + 1,
            resolution = CASE WHEN $2 IN ('resolved','closed') AND $3::text IS NOT NULL THEN $3 WHEN $2 = 'investigating' THEN NULL ELSE resolution END,
            outcome = COALESCE($4, outcome), owner = COALESCE($5, owner),
            resolved_at = CASE WHEN $2 = 'resolved' THEN now() WHEN $2 = 'investigating' THEN NULL ELSE resolved_at END,
            closed_at = CASE WHEN $2 = 'closed' THEN now() WHEN $2 = 'investigating' THEN NULL ELSE closed_at END
         WHERE id = $1 AND version = $6",
    )
    .bind(id)
    .bind(to.as_str())
    .bind(&reason)
    .bind(&req.outcome)
    .bind(req.owner)
    .bind(req.expected_version)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::stale());
    }
    let kind = if matches!(from, IncidentState::Closed | IncidentState::Resolved) && to == IncidentState::Investigating {
        "reopened"
    } else {
        "transition"
    };
    sqlx::query(
        "INSERT INTO incident_history (incident_id, actor, kind, from_state, to_state, note, details) VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(p.user_id)
    .bind(kind)
    .bind(from.as_str())
    .bind(to.as_str())
    .bind(&reason)
    .bind(json!({"outcome": req.outcome, "owner": req.owner}))
    .execute(&mut *tx)
    .await?;
    Audit::new("incidents.transition", "incident", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"from": from.as_str(), "to": to.as_str()}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    state.publish("incidents", Some(id.to_string()));
    Ok(Json(incident_detail(&state, id).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct IncidentNote {
    pub note: String,
}

#[utoipa::path(post, path = "/api/v1/incidents/{id}/notes", tag = "soc", request_body = IncidentNote, params(("id" = Uuid, Path)), responses((status = 200, body = IncidentDetail)))]
pub async fn add_incident_note(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<IncidentNote>,
) -> ApiResult<Json<IncidentDetail>> {
    let i = load_incident(&state, id).await?;
    authorize(&state, &p, Permission::ManageIncidents, incident_scope(&i), "incidents.note", "incident", Some(id.to_string())).await?;
    let note = req.note.trim();
    if note.is_empty() || note.len() > 5000 {
        return Err(ApiError::invalid("note", "1-5000 characters"));
    }
    sqlx::query("INSERT INTO incident_history (incident_id, actor, kind, note) VALUES ($1,$2,'note',$3)")
        .bind(id)
        .bind(p.user_id)
        .bind(rustgate_domain::redact::redact_text(note))
        .execute(&state.db)
        .await?;
    state.publish("incidents", Some(id.to_string()));
    Ok(Json(incident_detail(&state, id).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct LinkAlert {
    pub alert_id: Uuid,
}

#[utoipa::path(post, path = "/api/v1/incidents/{id}/alerts", tag = "soc", request_body = LinkAlert, params(("id" = Uuid, Path)), responses((status = 200, body = IncidentDetail)))]
pub async fn link_incident_alert(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<LinkAlert>,
) -> ApiResult<Json<IncidentDetail>> {
    let i = load_incident(&state, id).await?;
    authorize(&state, &p, Permission::ManageIncidents, incident_scope(&i), "incidents.link_alert", "incident", Some(id.to_string()))
        .await?;
    let a = load_alert(&state, &p, req.alert_id).await?;
    if i.cluster_id.is_some() && a.cluster_id != i.cluster_id {
        return Err(ApiError::conflict("scope_mismatch", "Alert belongs to a different cluster than the incident"));
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO incident_alerts (incident_id, alert_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
        .bind(id)
        .bind(req.alert_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO incident_history (incident_id, actor, kind, details) VALUES ($1,$2,'alert_linked',$3)")
        .bind(id)
        .bind(p.user_id)
        .bind(json!({"alert_id": req.alert_id}))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(incident_detail(&state, id).await?))
}

// ------------------------------------------------------------------ webhooks (SOC-05)

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Webhook {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub min_severity: String,
    pub enabled: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub version: i64,
}

#[utoipa::path(get, path = "/api/v1/webhooks", tag = "soc", responses((status = 200, body = Vec<Webhook>)))]
pub async fn list_webhooks(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Webhook>>> {
    authorize_global(&state, &p, Permission::ManageSystem, "webhooks.list", "webhook").await?;
    Ok(Json(
        sqlx::query_as("SELECT id, name, url, min_severity, enabled, created_at, version FROM webhooks ORDER BY name")
            .fetch_all(&state.db)
            .await?,
    ))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateWebhook {
    pub name: String,
    /// HTTPS URL whose host is in the controller's webhook allowlist.
    pub url: String,
    pub min_severity: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct WebhookCreated {
    #[serde(flatten)]
    pub webhook: Webhook,
    /// HMAC-SHA256 signing secret. Shown once.
    pub signing_secret: String,
}

#[utoipa::path(post, path = "/api/v1/webhooks", tag = "soc", request_body = CreateWebhook, responses((status = 201, body = WebhookCreated)))]
pub async fn create_webhook(State(state): State<AppState>, p: Principal, Json(req): Json<CreateWebhook>) -> ApiResult<Response> {
    authorize_global(&state, &p, Permission::ManageSystem, "webhooks.create", "webhook").await?;
    check_webhook_url(&req.url, &state.cfg.webhook_allowlist).map_err(|e| ApiError::invalid("url", e))?;
    let sev = req.min_severity.clone().unwrap_or_else(|| "high".into());
    if !rustgate_contracts::events::SEVERITIES.contains(&sev.as_str()) {
        return Err(ApiError::invalid("min_severity", "unknown severity"));
    }
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::invalid("name", "1-100 characters"));
    }
    let secret = crate::crypto::random_token(32);
    let secret_id = state.secrets.put("webhook_signing", secret.as_bytes()).await.map_err(|_| ApiError::internal())?;
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO webhooks (id, name, url, secret_id, min_severity) VALUES ($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(name)
        .bind(&req.url)
        .bind(secret_id)
        .bind(&sev)
        .execute(&mut *tx)
        .await?;
    Audit::new("webhooks.create", "webhook", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"name": name, "url": rustgate_domain::redact::redact_query(&req.url), "min_severity": sev}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    let webhook = sqlx::query_as("SELECT id, name, url, min_severity, enabled, created_at, version FROM webhooks WHERE id = $1")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    Ok(created(WebhookCreated { webhook, signing_secret: secret }))
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateWebhook {
    pub enabled: Option<bool>,
    pub min_severity: Option<String>,
}

#[utoipa::path(patch, path = "/api/v1/webhooks/{id}", tag = "soc", request_body = UpdateWebhook, params(("id" = Uuid, Path)), responses((status = 200, body = Webhook)))]
pub async fn update_webhook(
    State(state): State<AppState>,
    p: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateWebhook>,
) -> ApiResult<Json<Webhook>> {
    authorize_global(&state, &p, Permission::ManageSystem, "webhooks.update", "webhook").await?;
    if let Some(s) = &req.min_severity {
        if !rustgate_contracts::events::SEVERITIES.contains(&s.as_str()) {
            return Err(ApiError::invalid("min_severity", "unknown severity"));
        }
    }
    let mut tx = state.db.begin().await?;
    let row: Option<Webhook> = sqlx::query_as(
        "UPDATE webhooks SET enabled = COALESCE($2, enabled), min_severity = COALESCE($3, min_severity), version = version + 1 WHERE id = $1
         RETURNING id, name, url, min_severity, enabled, created_at, version",
    )
    .bind(id)
    .bind(req.enabled)
    .bind(&req.min_severity)
    .fetch_optional(&mut *tx)
    .await?;
    let row = row.ok_or_else(|| ApiError::not_found("webhook"))?;
    Audit::new("webhooks.update", "webhook", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"enabled": req.enabled, "min_severity": req.min_severity}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(row))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Delivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub webhook_name: String,
    pub alert_id: Option<Uuid>,
    pub status: String,
    pub attempts: i32,
    pub next_attempt_at: chrono::DateTime<chrono::Utc>,
    pub last_error: Option<String>,
    pub last_status: Option<i32>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub delivered_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[utoipa::path(get, path = "/api/v1/deliveries", tag = "soc", responses((status = 200, body = Vec<Delivery>)))]
pub async fn list_deliveries(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Delivery>>> {
    require_events(&state, &p).await?;
    Ok(Json(
        sqlx::query_as(
            "SELECT d.id, d.webhook_id, w.name AS webhook_name, d.alert_id, d.status, d.attempts, d.next_attempt_at, d.last_error, d.last_status,
                d.created_at, d.delivered_at FROM notification_deliveries d JOIN webhooks w ON w.id = d.webhook_id ORDER BY d.created_at DESC LIMIT 200",
        )
        .fetch_all(&state.db)
        .await?,
    ))
}

#[utoipa::path(post, path = "/api/v1/deliveries/{id}/retry", tag = "soc", params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn retry_delivery(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    authorize_global(&state, &p, Permission::ManageSystem, "deliveries.retry", "delivery").await?;
    let mut tx = state.db.begin().await?;
    let r = sqlx::query("UPDATE notification_deliveries SET status = 'pending', attempts = 0, next_attempt_at = now() WHERE id = $1 AND status = 'exhausted'")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::conflict("not_exhausted", "Only exhausted deliveries can be retried manually"));
    }
    Audit::new("deliveries.retry", "delivery", "succeeded").actor(p.user_id, &p.username).resource(id).write(&mut *tx).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ SOC metrics (SOC-06)

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct SourceStatus {
    pub source_id: String,
    pub kind: String,
    pub cluster_id: Option<Uuid>,
    pub node: Option<String>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
    pub dropped_total: i64,
    pub spool_bytes: i64,
    pub gap_open: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SocMetrics {
    pub events_last_hour: i64,
    pub late_events_last_hour: i64,
    /// p95 of received_at - observed_at in seconds over the last hour.
    pub ingest_lag_p95_secs: Option<f64>,
    /// p95 of detected_at - earliest evidence over the last 24 hours.
    pub detection_latency_p95_secs: Option<f64>,
    pub open_alerts: i64,
    pub open_critical: i64,
    pub pending_deliveries: i64,
    pub exhausted_deliveries: i64,
    pub sources: Vec<SourceStatus>,
    pub coverage_gaps: i64,
    /// Open alerts per severity (critical, high, medium, low).
    pub open_by_severity: std::collections::BTreeMap<String, i64>,
    /// Median and p95 time from incident creation to resolution, incidents resolved in the last 30 days.
    pub resolution_p50_secs: Option<f64>,
    pub resolution_p95_secs: Option<f64>,
    pub resolved_incidents_30d: i64,
}

#[utoipa::path(get, path = "/api/v1/soc/metrics", tag = "soc", responses((status = 200, body = SocMetrics)))]
pub async fn soc_metrics(State(state): State<AppState>, p: Principal) -> ApiResult<Json<SocMetrics>> {
    let scope = require_events(&state, &p).await?;
    let now = state.clock.now();
    let (events_last_hour, late_events_last_hour, ingest_lag_p95_secs): (i64, i64, Option<f64>) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE late),
            percentile_cont(0.95) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM (received_at - observed_at)))::float8
         FROM events WHERE received_at > $1 AND ($2::uuid[] IS NULL OR cluster_id = ANY($2))",
    )
    .bind(now - chrono::Duration::hours(1))
    .bind(&scope)
    .fetch_one(&state.db)
    .await?;
    let (detection_latency_p95_secs, open_alerts, open_critical): (Option<f64>, i64, i64) = sqlx::query_as(
        "SELECT (SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM (detected_at - earliest_event_at)))::float8
                 FROM alerts WHERE detected_at > $1 AND earliest_event_at IS NOT NULL AND ($2::uuid[] IS NULL OR cluster_id = ANY($2))),
                (SELECT COUNT(*) FROM alerts WHERE status = 'open' AND ($2::uuid[] IS NULL OR cluster_id = ANY($2))),
                (SELECT COUNT(*) FROM alerts WHERE status = 'open' AND severity = 'critical' AND ($2::uuid[] IS NULL OR cluster_id = ANY($2)))",
    )
    .bind(now - chrono::Duration::hours(24))
    .bind(&scope)
    .fetch_one(&state.db)
    .await?;
    let (pending_deliveries, exhausted_deliveries): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE status = 'pending'), COUNT(*) FILTER (WHERE status = 'exhausted') FROM notification_deliveries",
    )
    .fetch_one(&state.db)
    .await?;
    let sources: Vec<SourceStatus> = sqlx::query_as(
        "SELECT source_id, kind, cluster_id, node, last_seen_at, dropped_total, spool_bytes, gap_open FROM event_sources
         WHERE ($1::uuid[] IS NULL OR cluster_id = ANY($1)) ORDER BY kind, source_id LIMIT 500",
    )
    .bind(&scope)
    .fetch_all(&state.db)
    .await?;
    let coverage_gaps = sources.iter().filter(|s| s.gap_open).count() as i64;
    let by_sev: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, COUNT(*) FROM alerts WHERE status = 'open' AND ($1::uuid[] IS NULL OR cluster_id = ANY($1)) GROUP BY severity",
    )
    .bind(&scope)
    .fetch_all(&state.db)
    .await?;
    let mut open_by_severity: std::collections::BTreeMap<String, i64> =
        ["critical", "high", "medium", "low"].into_iter().map(|s| (s.to_string(), 0)).collect();
    open_by_severity.extend(by_sev);
    let (resolution_p50_secs, resolution_p95_secs, resolved_incidents_30d): (Option<f64>, Option<f64>, i64) = sqlx::query_as(
        "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY d), percentile_cont(0.95) WITHIN GROUP (ORDER BY d), COUNT(*) FROM (
           SELECT EXTRACT(EPOCH FROM (resolved_at - created_at))::float8 AS d FROM incidents
           WHERE resolved_at IS NOT NULL AND resolved_at > $1 AND ($2::uuid[] IS NULL OR cluster_id = ANY($2))) t",
    )
    .bind(now - chrono::Duration::days(30))
    .bind(&scope)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(SocMetrics {
        open_by_severity,
        resolution_p50_secs,
        resolution_p95_secs,
        resolved_incidents_30d,
        events_last_hour,
        late_events_last_hour,
        ingest_lag_p95_secs,
        detection_latency_p95_secs,
        open_alerts,
        open_critical,
        pending_deliveries,
        exhausted_deliveries,
        sources,
        coverage_gaps,
    }))
}
