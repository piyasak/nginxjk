//! Background workers: telemetry watchdog (TEL-01), webhook deliveries (SOC-05), audit
//! forwarding into SOC events, certificate expiry checks (PX-03), approval expiry and
//! retention.

use std::time::Duration;

use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

use crate::services::soc;
use crate::state::AppState;

pub const MAX_DELIVERY_ATTEMPTS: i32 = 5;

pub fn spawn_all(state: &AppState) {
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(5), "watchdog", |s| Box::pin(watchdog(s))));
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(1), "deliveries", |s| Box::pin(deliver_due(s))));
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(2), "audit-forwarder", |s| Box::pin(forward_audit(s))));
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(300), "cert-expiry", |s| Box::pin(cert_expiry(s))));
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(15), "approval-expiry", |s| Box::pin(expire_approvals(s))));
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(3600), "retention", |s| Box::pin(retention(s))));
    tokio::spawn(loop_every(state.clone(), Duration::from_secs(3600), "acme-renewal", |s| Box::pin(crate::services::acme::renew_due(s))));
}

type BoxFut = std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>>;

async fn loop_every(state: AppState, every: Duration, name: &'static str, f: fn(AppState) -> BoxFut) {
    loop {
        if let Err(e) = f(state.clone()).await {
            tracing::warn!(worker = name, error = %e, "worker iteration failed");
        }
        tokio::time::sleep(every).await;
    }
}

/// TEL-01: collector heartbeat missing for the configured period opens a coverage gap.
pub async fn watchdog(state: AppState) -> anyhow::Result<()> {
    let threshold = state.rules.heartbeat_missing_secs as f64;
    let silent: Vec<(String, Option<Uuid>, Option<String>, chrono::DateTime<Utc>)> = sqlx::query_as(
        "UPDATE event_sources SET gap_open = true
         WHERE kind = 'collector' AND NOT gap_open AND last_seen_at < $1 - make_interval(secs => $2)
         RETURNING source_id, cluster_id, node, last_seen_at",
    )
    .bind(state.clock.now())
    .bind(threshold)
    .fetch_all(&state.db)
    .await?;
    for (source, cluster, node, last) in silent {
        let mut e = soc::internal_event(
            "controller",
            "controller:watchdog",
            format!("hb:{source}:{}", last.timestamp()),
            "telemetry.heartbeat_missing",
            "high",
            json!({"collector_source_id": source, "last_seen_at": last}),
        );
        e.cluster_id = cluster;
        e.node = node;
        soc::emit(&state, e).await;
    }
    Ok(())
}

pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub fn backoff_secs(attempts: i32) -> i64 {
    2i64.pow(attempts.clamp(0, 10) as u32)
}

pub async fn deliver_due(state: AppState) -> anyhow::Result<()> {
    let due: Vec<(Uuid, Uuid, Value, i32)> = sqlx::query_as(
        "SELECT id, webhook_id, payload, attempts FROM notification_deliveries
         WHERE status = 'pending' AND next_attempt_at <= $1 ORDER BY next_attempt_at LIMIT 20",
    )
    .bind(state.clock.now())
    .fetch_all(&state.db)
    .await?;
    for (id, hook, payload, attempts) in due {
        let (url, secret_id, enabled): (String, Uuid, bool) =
            sqlx::query_as("SELECT url, secret_id, enabled FROM webhooks WHERE id = $1").bind(hook).fetch_one(&state.db).await?;
        let attempt = attempts + 1;
        let result = if !enabled {
            Err("webhook disabled".to_string())
        } else if let Err(e) = crate::services::notifier::check_webhook_url(&url, &state.cfg.webhook_allowlist) {
            Err(e)
        } else {
            let secret = state.secrets.get(secret_id).await?;
            let body = serde_json::to_vec(&payload)?;
            let headers = vec![
                ("x-rustgate-delivery".to_string(), id.to_string()),
                ("x-rustgate-attempt".to_string(), attempt.to_string()),
                ("x-rustgate-signature".to_string(), sign(&secret, &body)),
            ];
            state.notifier.post(&url, body, headers).await
        };
        let now = state.clock.now();
        match result {
            Ok(code) if (200..300).contains(&code) => {
                sqlx::query("UPDATE notification_deliveries SET status = 'delivered', attempts = $2, last_status = $3, last_error = NULL, delivered_at = $4 WHERE id = $1")
                    .bind(id)
                    .bind(attempt)
                    .bind(code as i32)
                    .bind(now)
                    .execute(&state.db)
                    .await?;
            }
            other => {
                let (code, err) = match other {
                    Ok(c) => (Some(c as i32), format!("HTTP {c}")),
                    Err(e) => (None, e),
                };
                let exhausted = attempt >= MAX_DELIVERY_ATTEMPTS;
                sqlx::query(
                    "UPDATE notification_deliveries SET status = $2, attempts = $3, last_status = $4, last_error = $5,
                       next_attempt_at = $6 + make_interval(secs => $7) WHERE id = $1",
                )
                .bind(id)
                .bind(if exhausted { "exhausted" } else { "pending" })
                .bind(attempt)
                .bind(code)
                .bind(err)
                .bind(now)
                .bind(backoff_secs(attempt) as f64)
                .execute(&state.db)
                .await?;
            }
        }
        state.publish("notifications", Some(id.to_string()));
    }
    Ok(())
}

/// Forward audit records into the SOC pipeline (source `audit`). Failed logins become
/// `auth.login_failed` events for AUTH-01.
pub async fn forward_audit(state: AppState) -> anyhow::Result<()> {
    let last: i64 = sqlx::query_as::<_, (Value,)>("SELECT value FROM system_state WHERE key = 'audit_forwarded'")
        .fetch_optional(&state.db)
        .await?
        .and_then(|(v,)| v.as_i64())
        .unwrap_or(0);
    let rows: Vec<(i64, chrono::DateTime<Utc>, Option<Uuid>, String, String, Option<String>, String, Value, Option<String>)> = sqlx::query_as(
        "SELECT id, at, actor, action, resource_type, resource_id, result, details, request_id FROM audit_log WHERE id > $1 ORDER BY id LIMIT 500",
    )
    .bind(last)
    .fetch_all(&state.db)
    .await?;
    let Some(max) = rows.last().map(|r| r.0) else { return Ok(()) };
    let mut events = Vec::new();
    for (id, at, actor, action, rtype, rid, result, details, request_id) in rows {
        let (kind, attributes) = if action == "session.login" && result == "failed" {
            ("auth.login_failed".to_string(), json!({"source_ip": details.get("source_ip"), "username": details.get("username")}))
        } else {
            (
                format!("audit.{result}"),
                json!({"action": action, "resource_type": rtype, "resource_id": rid, "actor": actor, "details": details}),
            )
        };
        let severity = if result == "denied" || kind == "auth.login_failed" { "low" } else { "info" };
        let mut e = soc::internal_event("audit", "controller:audit", format!("audit:{id}"), &kind, severity, attributes);
        e.observed_at = at;
        e.request_id = request_id;
        events.push(e);
    }
    soc::ingest(&state, events, soc::IngestContext::default()).await.map_err(|e| anyhow::anyhow!("ingest failed: {}", e.message))?;
    sqlx::query("INSERT INTO system_state (key, value) VALUES ('audit_forwarded', $1) ON CONFLICT (key) DO UPDATE SET value = $1, updated_at = now()")
        .bind(json!(max))
        .execute(&state.db)
        .await?;
    Ok(())
}

pub async fn cert_expiry(state: AppState) -> anyhow::Result<()> {
    let now = state.clock.now();
    let rows: Vec<(Uuid, i64, chrono::DateTime<Utc>, Vec<String>)> = sqlx::query_as(
        // The current version and any version an active revision still serves: a rotation
        // or renewal waiting for go-live must not silence alerts for the live certificate.
        "SELECT c.id, v.version, v.not_after, v.sans FROM certificates c
         JOIN certificate_versions v ON v.certificate_id = c.id
         WHERE c.archived_at IS NULL AND (v.version = c.current_version OR EXISTS (
            SELECT 1 FROM gateways g JOIN revisions r ON r.gateway_id = g.id AND r.number = g.active_revision,
                   jsonb_array_elements(r.snapshot->'certificates') ce
            WHERE (ce->>'id')::uuid = c.id AND (ce->>'version')::bigint = v.version))",
    )
    .fetch_all(&state.db)
    .await?;
    for (id, version, not_after, sans) in rows {
        if let Some(level) = rustgate_domain::cert::expiry_alert_level(not_after, now) {
            let e = soc::internal_event(
                "controller",
                "controller:certificates",
                format!("cert:{id}:{version}:{level}"),
                "certificate.expiring",
                if level <= 7 { "high" } else { "medium" },
                json!({"certificate_id": id, "version": version, "not_after": not_after, "threshold_days": level, "sans": sans}),
            );
            soc::emit(&state, e).await;
        }
    }
    Ok(())
}

/// Approved changes whose approvals all expired fall back to pending approval.
pub async fn expire_approvals(state: AppState) -> anyhow::Result<()> {
    let n = sqlx::query(
        "UPDATE changes c SET status = 'expired', updated_at = now(), version = version + 1
         WHERE c.status = 'approved' AND NOT EXISTS (
            SELECT 1 FROM approvals a WHERE a.change_id = c.id AND a.revoked_at IS NULL AND a.expires_at > $1)",
    )
    .bind(state.clock.now())
    .execute(&state.db)
    .await?;
    if n.rows_affected() > 0 {
        state.publish("changes", None);
    }
    Ok(())
}

/// Retention: events 30d, alerts 90d, audit and incident history 365d. Evidence linked
/// to open incidents is preserved.
pub async fn retention(state: AppState) -> anyhow::Result<()> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SET LOCAL rustgate.retention = 'on'").execute(&mut *tx).await?;
    sqlx::query(
        "DELETE FROM events e WHERE e.received_at < now() - interval '30 days'
         AND NOT EXISTS (SELECT 1 FROM alert_evidence ev JOIN incident_alerts ia ON ia.alert_id = ev.alert_id
                         JOIN incidents i ON i.id = ia.incident_id WHERE ev.event_pk = e.id AND i.state <> 'closed')",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM event_keys k WHERE k.received_at < now() - interval '30 days' AND NOT EXISTS (SELECT 1 FROM events e WHERE e.id = k.event_pk)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM alert_evidence ev USING alerts a WHERE ev.alert_id = a.id AND a.last_seen < now() - interval '90 days'
         AND NOT EXISTS (SELECT 1 FROM incident_alerts ia WHERE ia.alert_id = a.id)",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM alerts a WHERE a.last_seen < now() - interval '90 days' AND NOT EXISTS (SELECT 1 FROM incident_alerts ia WHERE ia.alert_id = a.id)
         AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.alert_id = a.id)",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM audit_log WHERE at < now() - interval '365 days'").execute(&mut *tx).await?;
    sqlx::query("DELETE FROM metric_samples WHERE sampled_at < now() - interval '30 days'").execute(&mut *tx).await?;
    sqlx::query("DELETE FROM login_attempts WHERE at < now() - interval '30 days'").execute(&mut *tx).await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now() - interval '7 days'").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soc05_signature_and_backoff() {
        assert_eq!(
            sign(b"key", b"The quick brown fox jumps over the lazy dog"),
            "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        assert_eq!(backoff_secs(1), 2);
        assert_eq!(backoff_secs(4), 16);
    }
}
