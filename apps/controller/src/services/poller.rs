//! Polls proxy observed state: readiness, observed digest (CFG-01 drift), per-route
//! counters (metric samples + `proxy.summary` events for WEB-01) and upstream health.

use std::collections::HashMap;
use std::time::Duration;

use rustgate_contracts::proxy::RouteCounters;
use serde_json::json;
use uuid::Uuid;

use crate::services::compile::GATEWAY_COLUMNS;
use crate::services::soc;
use crate::state::AppState;

pub async fn run(state: AppState) {
    let mut previous: HashMap<(Uuid, Uuid), RouteCounters> = HashMap::new();
    let mut last_at: HashMap<Uuid, chrono::DateTime<chrono::Utc>> = HashMap::new();
    loop {
        if let Err(e) = poll_once(&state, &mut previous, &mut last_at).await {
            tracing::warn!(error = %e, "proxy poll failed");
        }
        tokio::time::sleep(Duration::from_secs(state.cfg.proxy_poll_secs)).await;
    }
}

pub async fn poll_once(
    state: &AppState,
    previous: &mut HashMap<(Uuid, Uuid), RouteCounters>,
    last_at: &mut HashMap<Uuid, chrono::DateTime<chrono::Utc>>,
) -> anyhow::Result<()> {
    let gateways: Vec<crate::services::compile::GatewayRow> = sqlx::query_as(&format!("SELECT {GATEWAY_COLUMNS} FROM gateways"))
        .fetch_all(&state.db)
        .await?;
    for gw in gateways {
        let status = match state.gateway_client.status(&gw.proxy_admin_url).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(gateway = %gw.id, error = %e, "proxy status unavailable");
                sqlx::query("UPDATE gateways SET proxy_ready = NULL WHERE id = $1").bind(gw.id).execute(&state.db).await?;
                continue;
            }
        };
        let now = state.clock.now();
        let summary = json!({
            "ready": status.ready,
            "targets": status.targets,
            "started_at": status.started_at,
            "rejected_snapshots": status.rejected_snapshots,
            "polled_at": now,
        });
        sqlx::query(
            "UPDATE gateways SET observed_revision = $2, observed_digest = $3, observed_at = $4, proxy_ready = $5, last_status = $6 WHERE id = $1",
        )
        .bind(gw.id)
        .bind(status.active_revision)
        .bind(&status.active_digest)
        .bind(now)
        .bind(status.ready)
        .bind(&summary)
        .execute(&state.db)
        .await?;

        // CFG-01: observed digest differs from acknowledged outside a deployment
        let deploying: (bool,) = sqlx::query_as("SELECT deploying FROM gateways WHERE id = $1").bind(gw.id).fetch_one(&state.db).await?;
        if let (Some(ack), Some(obs)) = (&gw.acknowledged_digest, &status.active_digest) {
            if ack != obs && !deploying.0 {
                let mut e = soc::internal_event(
                    "controller",
                    &format!("controller:drift:{}", gw.id),
                    format!("drift:{}:{obs}", gw.id),
                    "config.drift",
                    "high",
                    json!({"gateway_id": gw.id, "acknowledged_digest": ack, "observed_digest": obs, "observed_revision": status.active_revision}),
                );
                e.cluster_id = gw.cluster_id;
                soc::emit(state, e).await;
            }
        }

        let window = last_at.get(&gw.id).map(|t| (now - *t).num_milliseconds() as f64 / 1000.0);
        last_at.insert(gw.id, now);
        for rc in &status.routes {
            let key = (gw.id, rc.route_id);
            let prev = previous.insert(key, rc.clone());
            let Some(window) = window else { continue };
            let delta = |cur: u64, old: Option<u64>| match old {
                Some(o) if cur >= o => cur - o,
                _ => cur, // first observation after restart counts from zero
            };
            let p = prev.as_ref();
            let requests = delta(rc.requests, p.map(|p| p.requests));
            let errors = delta(rc.status_5xx, p.map(|p| p.status_5xx));
            let buckets: Vec<u64> = rc
                .latency_buckets
                .iter()
                .enumerate()
                .map(|(i, c)| delta(*c, p.and_then(|p| p.latency_buckets.get(i).copied())))
                .collect();
            sqlx::query(
                "INSERT INTO metric_samples (gateway_id, route_id, sampled_at, window_secs, requests, errors_5xx, latency_buckets) VALUES ($1,$2,$3,$4,$5,$6,$7)",
            )
            .bind(gw.id)
            .bind(rc.route_id)
            .bind(now)
            .bind(window)
            .bind(requests as i64)
            .bind(errors as i64)
            .bind(json!(buckets))
            .execute(&state.db)
            .await?;
            if requests > 0 {
                let mut e = soc::internal_event(
                    "proxy",
                    &format!("proxy:{}", gw.id),
                    format!("summary:{}:{}", rc.route_id, now.timestamp_millis()),
                    "proxy.summary",
                    "info",
                    json!({"requests": requests, "errors_5xx": errors, "window_secs": window}),
                );
                e.route_id = Some(rc.route_id);
                e.cluster_id = gw.cluster_id;
                soc::emit(state, e).await;
            }
        }
        state.publish("overview", None);
    }
    Ok(())
}
