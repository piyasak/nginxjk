//! Event ingestion, rule evaluation, alert grouping and notification enqueueing
//! (SOC-01, SOC-03, SOC-05).

use chrono::{DateTime, Utc};
use rustgate_contracts::events::{validate_envelope, EventEnvelope, IngestResult, RejectedEvent};
use rustgate_domain::redact::{redact_json, redact_text};
use rustgate_rules::{count_breached, evaluate, in_group_window, is_late, web_breached, Check, Detection, EventFacts};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::ApiResult;
use crate::state::AppState;

#[derive(Debug, Clone, Default)]
pub struct IngestContext {
    /// Demo endpoint only: accept and label simulated events.
    pub demo: bool,
    /// Scope enforced from the collector identity.
    pub forced_cluster: Option<Uuid>,
    pub agent_id: Option<Uuid>,
}

pub fn severity_rank(s: &str) -> i32 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

type Evidence = (Uuid, String, String, DateTime<Utc>);

pub async fn ingest(state: &AppState, events: Vec<EventEnvelope>, ctx: IngestContext) -> ApiResult<IngestResult> {
    let mut result = IngestResult::default();
    for (index, mut e) in events.into_iter().enumerate() {
        if let Err(reason) = validate_envelope(&e) {
            result.rejected.push(RejectedEvent { index, reason });
            continue;
        }
        if ctx.demo {
            e.simulated = true;
        } else if e.simulated {
            result.rejected.push(RejectedEvent {
                index,
                reason: "simulated events are rejected on real ingestion endpoints".into(),
            });
            continue;
        }
        if let Some(forced) = ctx.forced_cluster {
            if e.cluster_id.is_some() && e.cluster_id != Some(forced) {
                result.rejected.push(RejectedEvent {
                    index,
                    reason: "cluster outside the collector's scope".into(),
                });
                continue;
            }
            e.cluster_id = Some(forced);
            // A collector may only reference services of its own cluster.
            if let Some(sid) = e.service_id {
                let ok: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM services WHERE id = $1 AND cluster_id = $2")
                    .bind(sid)
                    .bind(forced)
                    .fetch_optional(&state.db)
                    .await?;
                if ok.is_none() {
                    result.rejected.push(RejectedEvent {
                        index,
                        reason: "service outside the collector's scope".into(),
                    });
                    continue;
                }
            }
        }
        // Resolve the Swarm service label (untrusted text) to a known service of the cluster.
        if e.service_id.is_none() {
            if let (Some(cluster), Some(name)) = (e.cluster_id, e.attributes.get("swarm_service").and_then(Value::as_str)) {
                let found: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM services WHERE cluster_id = $1 AND name = $2 AND removed_at IS NULL")
                    .bind(cluster)
                    .bind(name)
                    .fetch_optional(&state.db)
                    .await?;
                e.service_id = found.map(|f| f.0);
            }
        }
        match store_and_evaluate(state, e, &ctx).await? {
            Stored::Duplicate => result.duplicates += 1,
            Stored::New(touched) => {
                result.accepted += 1;
                result.alerts_touched += touched;
            }
        }
    }
    if result.accepted > 0 {
        state.publish("events", None);
    }
    Ok(result)
}

enum Stored {
    Duplicate,
    New(usize),
}

async fn store_and_evaluate(state: &AppState, e: EventEnvelope, ctx: &IngestContext) -> ApiResult<Stored> {
    let received = state.clock.now();
    let late = is_late(e.observed_at, received);
    let attributes = redact_json(&e.attributes);
    let request_id = e.request_id.as_deref().map(|r| redact_text(&r.chars().take(128).collect::<String>()));
    let severity = e.severity.clone().unwrap_or_else(|| "info".into());
    let pk = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO event_keys (source_id, event_id, event_pk, received_at) VALUES ($1,$2,$3,$4)
         ON CONFLICT (source_id, event_id) DO NOTHING RETURNING event_pk",
    )
    .bind(&e.source_id)
    .bind(&e.event_id)
    .bind(pk)
    .bind(received)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_none() {
        tx.rollback().await?;
        return Ok(Stored::Duplicate);
    }
    sqlx::query(
        "INSERT INTO events (id, source_id, event_id, observed_at, received_at, cluster_id, service_id, node, route_id, request_id, kind, source, severity, simulated, late, attributes)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(pk)
    .bind(&e.source_id)
    .bind(&e.event_id)
    .bind(e.observed_at)
    .bind(received)
    .bind(e.cluster_id)
    .bind(e.service_id)
    .bind(e.node.as_deref().map(|n| n.chars().take(128).collect::<String>()))
    .bind(e.route_id)
    .bind(&request_id)
    .bind(&e.kind)
    .bind(&e.source)
    .bind(&severity)
    .bind(e.simulated)
    .bind(late)
    .bind(&attributes)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO event_sources (source_id, cluster_id, agent_id, node, kind, last_seen_at, gap_open)
         VALUES ($1,$2,$3,$4,$5,$6,false)
         ON CONFLICT (source_id) DO UPDATE SET last_seen_at = GREATEST(event_sources.last_seen_at, EXCLUDED.last_seen_at),
           cluster_id = COALESCE(EXCLUDED.cluster_id, event_sources.cluster_id),
           agent_id = COALESCE(EXCLUDED.agent_id, event_sources.agent_id),
           node = COALESCE(EXCLUDED.node, event_sources.node), gap_open = false",
    )
    .bind(&e.source_id)
    .bind(e.cluster_id)
    .bind(ctx.agent_id)
    .bind(&e.node)
    .bind(&e.source)
    .bind(received)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let facts = EventFacts {
        kind: &e.kind,
        source: &e.source,
        observed_at: e.observed_at,
        cluster_id: e.cluster_id,
        service_id: e.service_id,
        route_id: e.route_id,
        node: e.node.as_deref(),
        attributes: &attributes,
    };
    let me: Evidence = (pk, e.source_id.clone(), e.event_id.clone(), e.observed_at);
    let mut touched = 0;
    for check in evaluate(&facts, &state.rules) {
        match check {
            Check::Single(d) => {
                apply_detection(state, &d, &facts, vec![me.clone()], e.simulated).await?;
                touched += 1;
            }
            Check::Count {
                detection,
                kind,
                attr,
                value,
                window_secs,
                threshold,
            } => {
                if late {
                    continue;
                }
                let rows: Vec<Evidence> = sqlx::query_as(
                    "SELECT id, source_id, event_id, observed_at FROM events
                     WHERE kind = $1 AND attributes->>$2 = $3 AND cluster_id IS NOT DISTINCT FROM $4
                       AND observed_at > $5 - make_interval(secs => $6) AND observed_at <= $5
                     ORDER BY observed_at LIMIT 500",
                )
                .bind(kind)
                .bind(attr)
                .bind(&value)
                .bind(e.cluster_id)
                .bind(e.observed_at)
                .bind(window_secs as f64)
                .fetch_all(&state.db)
                .await?;
                if count_breached(rows.len() as i64, threshold) {
                    apply_detection(state, &detection, &facts, rows, e.simulated).await?;
                    touched += 1;
                }
            }
            Check::WebErrors {
                detection,
                route_id,
                window_secs,
            } => {
                if late {
                    continue;
                }
                let (req, err): (Option<i64>, Option<i64>) = sqlx::query_as(
                    "SELECT SUM((attributes->>'requests')::bigint)::bigint, SUM((attributes->>'errors_5xx')::bigint)::bigint FROM events
                     WHERE kind = 'proxy.summary' AND route_id = $1
                       AND observed_at > $2 - make_interval(secs => $3) AND observed_at <= $2",
                )
                .bind(route_id)
                .bind(e.observed_at)
                .bind(window_secs as f64)
                .fetch_one(&state.db)
                .await?;
                if web_breached(req.unwrap_or(0), err.unwrap_or(0), &state.rules) {
                    apply_detection(state, &detection, &facts, vec![me.clone()], e.simulated).await?;
                    touched += 1;
                }
            }
        }
    }
    Ok(Stored::New(touched))
}

/// Group evidence into an alert keyed by cluster + rule + entity for 15 minutes from first
/// detection. Evidence links are unique so replays never double count.
async fn apply_detection(state: &AppState, d: &Detection, facts: &EventFacts<'_>, evidence: Vec<Evidence>, simulated: bool) -> ApiResult<()> {
    let now = state.clock.now();
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))").bind(&d.group_key).execute(&mut *tx).await?;
    let existing: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, detected_at FROM alerts WHERE group_key = $1 AND status <> 'closed' ORDER BY detected_at DESC LIMIT 1 FOR UPDATE",
    )
    .bind(&d.group_key)
    .fetch_optional(&mut *tx)
    .await?;
    let (alert_id, created) = match existing {
        Some((id, detected)) if in_group_window(detected, now) => (id, false),
        _ => {
            let id = Uuid::new_v4();
            let first = evidence.iter().map(|e| e.3).min().unwrap_or(facts.observed_at);
            sqlx::query(
                "INSERT INTO alerts (id, rule_id, rule_version, cluster_id, service_id, route_id, entity, group_key, severity, title, status,
                   first_seen, last_seen, earliest_event_at, detected_at, count, simulated)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11,$11,$11,$12,0,$13)",
            )
            .bind(id)
            .bind(d.rule_id)
            .bind(d.rule_version)
            .bind(facts.cluster_id)
            .bind(facts.service_id)
            .bind(facts.route_id)
            .bind(&d.entity)
            .bind(&d.group_key)
            .bind(d.severity)
            .bind(&d.title)
            .bind(first)
            .bind(now)
            .bind(simulated)
            .execute(&mut *tx)
            .await?;
            (id, true)
        }
    };
    let mut added = 0i64;
    for (pk, source_id, event_id, observed) in &evidence {
        let r = sqlx::query(
            "INSERT INTO alert_evidence (alert_id, source_id, event_id, event_pk, observed_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
        )
        .bind(alert_id)
        .bind(source_id)
        .bind(event_id)
        .bind(pk)
        .bind(observed)
        .execute(&mut *tx)
        .await?;
        added += r.rows_affected() as i64;
    }
    if added > 0 {
        let min_obs = evidence.iter().map(|e| e.3).min();
        let max_obs = evidence.iter().map(|e| e.3).max();
        sqlx::query(
            "UPDATE alerts SET count = count + $2, first_seen = LEAST(first_seen, $3), last_seen = GREATEST(last_seen, $4),
               earliest_event_at = LEAST(earliest_event_at, $3), simulated = simulated OR $5, version = version + 1 WHERE id = $1",
        )
        .bind(alert_id)
        .bind(added)
        .bind(min_obs)
        .bind(max_obs)
        .bind(simulated)
        .execute(&mut *tx)
        .await?;
    }
    if created {
        enqueue_notifications(&mut tx, alert_id, d, facts, simulated, now).await?;
    }
    tx.commit().await?;
    state.publish("alerts", Some(alert_id.to_string()));
    if created {
        state.job_wakeup.notify_waiters();
    }
    Ok(())
}

async fn enqueue_notifications(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert_id: Uuid,
    d: &Detection,
    facts: &EventFacts<'_>,
    simulated: bool,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let hooks: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, min_severity FROM webhooks WHERE enabled")
        .fetch_all(&mut **tx)
        .await?;
    for (hook, min) in hooks {
        if severity_rank(d.severity) < severity_rank(&min) {
            continue;
        }
        let delivery_id = Uuid::new_v4();
        // Never include secrets or raw request bodies: only alert metadata.
        let payload: Value = json!({
            "delivery_id": delivery_id,
            "type": "alert.opened",
            "alert": {
                "id": alert_id,
                "rule_id": d.rule_id,
                "rule_version": d.rule_version,
                "severity": d.severity,
                "title": d.title,
                "entity": d.entity,
                "cluster_id": facts.cluster_id,
                "service_id": facts.service_id,
                "route_id": facts.route_id,
                "simulated": simulated,
            },
            "created_at": now,
        });
        sqlx::query("INSERT INTO notification_deliveries (id, webhook_id, alert_id, payload, status, next_attempt_at) VALUES ($1,$2,$3,$4,'pending',$5)")
            .bind(delivery_id)
            .bind(hook)
            .bind(alert_id)
            .bind(payload)
            .bind(now)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Convenience for controller-generated events (proxy summaries, drift, heartbeats).
pub async fn emit(state: &AppState, e: EventEnvelope) {
    emit_labelled(state, e, false).await
}

/// Emit an internal event derived from simulated (demo) input, labelled as simulated.
pub async fn emit_labelled(state: &AppState, e: EventEnvelope, simulated: bool) {
    let ctx = IngestContext {
        demo: simulated,
        ..Default::default()
    };
    if let Err(err) = ingest(state, vec![e], ctx).await {
        tracing::error!(error = ?err, "failed to ingest internal event");
    }
}

pub fn internal_event(source: &str, source_id: &str, event_id: String, kind: &str, severity: &str, attributes: Value) -> EventEnvelope {
    EventEnvelope {
        source_id: source_id.to_string(),
        event_id,
        observed_at: Utc::now(),
        cluster_id: None,
        service_id: None,
        node: None,
        route_id: None,
        request_id: None,
        kind: kind.to_string(),
        source: source.to_string(),
        severity: Some(severity.to_string()),
        simulated: false,
        attributes,
    }
}
