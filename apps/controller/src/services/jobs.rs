//! Deployment coordinator and operation executor. External operations (proxy admin
//! calls, agent commands) always run outside database transactions.

use std::time::Duration;

use chrono::Utc;
use rustgate_contracts::agent::AgentCommand;
use rustgate_contracts::proxy::CertificateMaterial;
use rustgate_contracts::snapshot::{GatewaySnapshot, SnapshotEnvelope};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::audit::Audit;
use crate::services::compile::load_gateway;
use crate::services::gateway_client::GatewayError;
use crate::services::inventory;
use crate::state::AppState;

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct ChangeRow {
    pub id: Uuid,
    pub kind: String,
    pub resource_id: String,
    pub gateway_id: Option<Uuid>,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub payload: Value,
    pub base_version: i64,
    pub digest: String,
    pub requested_by: Uuid,
}

pub const CHANGE_COLUMNS: &str = "id, kind, resource_id, gateway_id, cluster_id, service_id, payload, base_version, digest, requested_by";

struct Outcome {
    status: &'static str,
    error: Option<String>,
    progress: Value,
}

fn ok(progress: Value) -> Outcome {
    Outcome {
        status: "succeeded",
        error: None,
        progress,
    }
}
fn fail(msg: impl Into<String>, progress: Value) -> Outcome {
    Outcome {
        status: "failed",
        error: Some(msg.into()),
        progress,
    }
}

pub async fn run_worker(state: AppState) {
    reconcile_interrupted(&state).await;
    loop {
        match claim_next(&state).await {
            Ok(Some((job_id, change_id, kind))) => {
                let st = state.clone();
                if matches!(kind.as_str(), "publish" | "rollback" | "activate") {
                    // publish jobs are serialized per gateway (single worker loop)
                    execute(st, job_id, change_id).await;
                } else {
                    tokio::spawn(execute(st, job_id, change_id));
                }
            }
            Ok(None) => {
                tokio::select! {
                    _ = state.job_wakeup.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "job claim failed");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

async fn claim_next(state: &AppState) -> sqlx::Result<Option<(Uuid, Uuid, String)>> {
    sqlx::query_as(
        "UPDATE jobs SET status = 'running', started_at = now(), updated_at = now(), attempts = attempts + 1
         WHERE id = (SELECT id FROM jobs WHERE status = 'queued' ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, change_id, kind",
    )
    .fetch_optional(&state.db)
    .await
}

/// Jobs left running by a previous controller process: publish jobs are reconciled
/// against the proxy's observed state; others become `unknown`.
async fn reconcile_interrupted(state: &AppState) {
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as("SELECT id, change_id, kind FROM jobs WHERE status = 'running'")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    for (job, change, kind) in rows {
        let msg = format!("controller restarted while {kind} was running; reconcile observed state before retrying");
        let _ = finish(state, job, change, Outcome {
            status: "unknown",
            error: Some(msg),
            progress: json!({"phase": "interrupted"}),
        })
        .await;
    }
}

async fn set_progress(state: &AppState, job: Uuid, progress: Value) {
    let _ = sqlx::query("UPDATE jobs SET progress = $2, updated_at = now() WHERE id = $1")
        .bind(job)
        .bind(progress)
        .execute(&state.db)
        .await;
    state.publish("jobs", Some(job.to_string()));
}

async fn finish(state: &AppState, job: Uuid, change: Uuid, o: Outcome) -> sqlx::Result<()> {
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE jobs SET status = $2, error = $3, progress = $4, finished_at = now(), updated_at = now() WHERE id = $1")
        .bind(job)
        .bind(o.status)
        .bind(&o.error)
        .bind(&o.progress)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE changes SET status = $2, updated_at = now(), version = version + 1 WHERE id = $1")
        .bind(change)
        .bind(o.status)
        .execute(&mut *tx)
        .await?;
    let (kind, requester): (String, Uuid) = sqlx::query_as("SELECT kind, requested_by FROM changes WHERE id = $1")
        .bind(change)
        .fetch_one(&mut *tx)
        .await?;
    let result = if o.status == "succeeded" { "succeeded" } else { "failed" };
    let action = format!("change.{kind}.execute");
    let mut a = Audit::new(&action, "change", result).resource(change).details(json!({"job_id": job, "status": o.status, "error": o.error}));
    a.actor = Some(requester);
    a.write(&mut *tx).await?;
    tx.commit().await?;
    state.publish("jobs", Some(job.to_string()));
    state.publish("changes", Some(change.to_string()));
    Ok(())
}

pub async fn execute(state: AppState, job: Uuid, change_id: Uuid) {
    let change: Option<ChangeRow> = sqlx::query_as(&format!("SELECT {CHANGE_COLUMNS} FROM changes WHERE id = $1"))
        .bind(change_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some(change) = change else {
        tracing::error!(%job, "job without change");
        return;
    };
    let outcome = match change.kind.as_str() {
        "publish" | "rollback" => run_publish(&state, job, &change).await,
        "scale" => run_scale(&state, job, &change).await,
        "drain" | "node_activate" => run_availability(&state, job, &change).await,
        "service_update" | "service_rollback" => run_service_update(&state, job, &change).await,
        "activate" => run_activate(&state, &change).await,
        other => fail(format!("unsupported change kind {other}"), json!({})),
    };
    if let Err(e) = finish(&state, job, change.id, outcome).await {
        tracing::error!(error = %e, %job, "failed to record job outcome");
    }
}

// ------------------------------------------------------------------ publish / rollback

async fn run_publish(state: &AppState, job: Uuid, change: &ChangeRow) -> Outcome {
    let Some(gateway_id) = change.gateway_id else {
        return fail("change has no gateway", json!({}));
    };
    let revision_id: Uuid = match change.payload.get("revision_id").and_then(Value::as_str).and_then(|s| s.parse().ok()) {
        Some(r) => r,
        None => return fail("change has no revision", json!({})),
    };
    let gw = match load_gateway(&state.db, gateway_id).await {
        Ok(Some(g)) => g,
        _ => return fail("gateway not found", json!({})),
    };
    let rev: Option<(i64, i64, Value, String, String)> =
        sqlx::query_as("SELECT number, base_revision, snapshot, digest, status FROM revisions WHERE id = $1 AND gateway_id = $2")
            .bind(revision_id)
            .bind(gateway_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some((number, base, snap_json, digest, status)) = rev else {
        return fail("revision not found", json!({}));
    };
    if status != "valid" {
        return fail(format!("revision {number} is {status}; only valid revisions can be published"), json!({"revision": number}));
    }
    if base != gw.active_revision {
        return fail(
            format!("drift: revision {number} was built on revision {base} but revision {} is active", gw.active_revision),
            json!({"revision": number}),
        );
    }
    let snapshot: GatewaySnapshot = match serde_json::from_value(snap_json) {
        Ok(s) => s,
        Err(_) => return fail("stored snapshot is unreadable", json!({})),
    };
    let _ = sqlx::query("UPDATE gateways SET deploying = true WHERE id = $1").bind(gateway_id).execute(&state.db).await;
    let result = deliver(state, job, &gw.proxy_admin_url, &snapshot, &digest, number).await;
    let _ = sqlx::query("UPDATE gateways SET deploying = false WHERE id = $1").bind(gateway_id).execute(&state.db).await;
    match result {
        Ok(observed) => {
            let r: sqlx::Result<()> = async {
                let mut tx = state.db.begin().await?;
                sqlx::query("UPDATE revisions SET status = 'published', published_at = now() WHERE id = $1")
                    .bind(revision_id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE gateways SET active_revision = $2, acknowledged_digest = $3, observed_revision = $2, observed_digest = $4,
                       observed_at = now(), proxy_ready = true, version = version + 1 WHERE id = $1",
                )
                .bind(gateway_id)
                .bind(number)
                .bind(&digest)
                .bind(&observed)
                .execute(&mut *tx)
                .await?;
                if change.kind == "rollback" {
                    restore_drafts(&mut tx, gateway_id, &snapshot).await?;
                }
                tx.commit().await?;
                Ok(())
            }
            .await;
            state.publish("revisions", Some(revision_id.to_string()));
            state.publish("routes", None);
            match r {
                Ok(()) => ok(json!({"phase": "active", "revision": number, "digest": digest})),
                Err(e) => Outcome {
                    status: "unknown",
                    error: Some(format!("proxy acknowledged revision {number} but recording it failed: {e}; reconcile")),
                    progress: json!({"phase": "acknowledged", "revision": number}),
                },
            }
        }
        Err((status, msg, progress)) => {
            if status == "failed" {
                let _ = sqlx::query("UPDATE revisions SET status = 'failed' WHERE id = $1 AND status = 'valid'")
                    .bind(revision_id)
                    .execute(&state.db)
                    .await;
            }
            Outcome {
                status,
                error: Some(msg),
                progress,
            }
        }
    }
}

/// Restore route drafts to match a rolled-back snapshot so subsequent edits start from
/// the active configuration.
async fn restore_drafts(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, gateway_id: Uuid, snap: &GatewaySnapshot) -> sqlx::Result<()> {
    let ids: Vec<Uuid> = snap.routes.iter().map(|r| r.id).collect();
    sqlx::query("UPDATE routes SET enabled = false, version = version + 1, updated_at = now() WHERE gateway_id = $1 AND archived_at IS NULL AND enabled AND NOT (id = ANY($2))")
        .bind(gateway_id)
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    for r in &snap.routes {
        sqlx::query(
            "UPDATE routes SET host = $2, prefix = $3, pool_id = $4, policy_id = $5, certificate_id = $6, strip_prefix = $7, websocket = $8,
               force_https = $9, enabled = true, archived_at = NULL, version = version + 1, updated_at = now() WHERE id = $1",
        )
        .bind(r.id)
        .bind(&r.host)
        .bind(&r.prefix)
        .bind(r.pool_id)
        .bind(r.policy_id)
        .bind(r.certificate_id)
        .bind(r.strip_prefix)
        .bind(r.websocket)
        .bind(r.force_https)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

type DeliverErr = (&'static str, String, Value);

/// Stage certificates, push the snapshot, and handle lost acknowledgements by querying
/// observed state before any retry.
async fn deliver(state: &AppState, job: Uuid, url: &str, snapshot: &GatewaySnapshot, digest: &str, number: i64) -> Result<String, DeliverErr> {
    set_progress(state, job, json!({"phase": "staging_certificates", "revision": number})).await;
    for c in &snapshot.certificates {
        let row: Option<(String, Uuid)> =
            sqlx::query_as("SELECT cert_pem, key_secret_id FROM certificate_versions WHERE certificate_id = $1 AND version = $2")
                .bind(c.id)
                .bind(c.version)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| ("failed", e.to_string(), json!({})))?;
        let Some((cert_pem, secret)) = row else {
            return Err(("failed", format!("certificate {} v{} is no longer available", c.id, c.version), json!({"phase": "staging_certificates"})));
        };
        let key = state
            .secrets
            .get(secret)
            .await
            .map_err(|_| ("failed", format!("certificate {} key is unavailable", c.id), json!({"phase": "staging_certificates"})))?;
        let m = CertificateMaterial {
            id: c.id,
            version: c.version,
            cert_pem,
            key_pem: String::from_utf8(key).unwrap_or_default(),
        };
        if let Err(e) = state.gateway_client.put_certificate(url, &m).await {
            return Err(("failed", format!("staging certificate failed: {e}"), json!({"phase": "staging_certificates"})));
        }
    }
    let env = SnapshotEnvelope {
        digest: digest.to_string(),
        snapshot: snapshot.clone(),
    };
    set_progress(state, job, json!({"phase": "activating", "revision": number})).await;
    for attempt in 0..2 {
        match state.gateway_client.put_snapshot(url, &env).await {
            Ok(ack) if ack.digest == digest => return Ok(ack.digest),
            Ok(ack) => {
                return Err(("unknown", format!("proxy acknowledged unexpected digest {}", ack.digest), json!({"phase": "verify"})));
            }
            Err(GatewayError::Rejected(e)) => {
                return Err((
                    "failed",
                    format!("proxy rejected revision {number}: {}; previous revision remains active", e.message),
                    json!({"phase": "rejected", "issues": e.issues, "code": e.code}),
                ));
            }
            Err(GatewayError::Unavailable(e)) => {
                return Err(("failed", format!("proxy unreachable ({e}); nothing was changed"), json!({"phase": "activating"})));
            }
            Err(GatewayError::Unknown(e)) => {
                // lost acknowledgement: query observed state before retrying
                match state.gateway_client.status(url).await {
                    Ok(s) if s.active_digest.as_deref() == Some(digest) => return Ok(digest.to_string()),
                    Ok(_) if attempt == 0 => {
                        tracing::warn!(error = %e, "lost acknowledgement; observed state differs; retrying once");
                        continue;
                    }
                    _ => {
                        return Err((
                            "unknown",
                            format!("activation outcome unknown ({e}); reconcile observed proxy state before retrying"),
                            json!({"phase": "activating"}),
                        ))
                    }
                }
            }
        }
    }
    Err(("unknown", "activation outcome unknown".into(), json!({"phase": "activating"})))
}

// ------------------------------------------------------------------ swarm operations

async fn preflight_cluster(state: &AppState, cluster_id: Uuid) -> Result<(), String> {
    let (fresh, _) = inventory::freshness(state, cluster_id).await.map_err(|_| "cluster not found".to_string())?;
    if !fresh {
        return Err("inventory is stale; writes are disabled until the agent reconnects".into());
    }
    let q = inventory::quorum(state, cluster_id).await.map_err(|_| "quorum unavailable".to_string())?;
    if !q.mutation_allowed {
        return Err(format!("quorum check blocks changes: {}", q.message));
    }
    Ok(())
}

async fn dispatch(state: &AppState, job: Uuid, cluster_id: Uuid, cmd: &AgentCommand) -> Result<(), (&'static str, String)> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO agent_commands (id, cluster_id, job_id, command, status) VALUES ($1,$2,$3,$4,'pending')")
        .bind(id)
        .bind(cluster_id)
        .bind(job)
        .bind(serde_json::to_value(cmd).unwrap())
        .execute(&state.db)
        .await
        .map_err(|e| ("failed", e.to_string()))?;
    set_progress(state, job, json!({"phase": "dispatched", "command_id": id})).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let (status, result): (String, Option<Value>) = sqlx::query_as("SELECT status, result FROM agent_commands WHERE id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| ("failed", e.to_string()))?;
        match status.as_str() {
            "succeeded" => return Ok(()),
            "failed" | "rejected" => {
                let msg = result.as_ref().and_then(|r| r.get("message")).and_then(Value::as_str).unwrap_or("agent reported failure");
                return Err(("failed", format!("agent {status} the command: {msg}")));
            }
            _ => {}
        }
        if tokio::time::Instant::now() > deadline {
            let _ = sqlx::query("UPDATE agent_commands SET status = 'unknown' WHERE id = $1 AND status IN ('pending','delivered')")
                .bind(id)
                .execute(&state.db)
                .await;
            let s = if status == "pending" { "failed" } else { "unknown" };
            let msg = if status == "pending" {
                "agent did not pick up the command; nothing was changed".to_string()
            } else {
                "agent did not report a result; reconcile inventory before retrying".to_string()
            };
            return Err((s, msg));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn run_scale(state: &AppState, job: Uuid, change: &ChangeRow) -> Outcome {
    let (Some(cluster_id), Some(service_id)) = (change.cluster_id, change.service_id) else {
        return fail("change lacks cluster or service", json!({}));
    };
    let replicas = change.payload.get("replicas").and_then(Value::as_i64).unwrap_or(0);
    let row: Option<(String, i64, String)> = sqlx::query_as("SELECT external_id, spec_version, mode FROM services WHERE id = $1 AND removed_at IS NULL")
        .bind(service_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some((external, version, mode)) = row else {
        return fail("service no longer exists", json!({}));
    };
    if version != change.base_version {
        return fail(format!("stale service version: expected {}, live {version}", change.base_version), json!({}));
    }
    if mode != "replicated" {
        return fail("global services cannot be scaled", json!({}));
    }
    if let Err(e) = preflight_cluster(state, cluster_id).await {
        return fail(e, json!({}));
    }
    let cmd = AgentCommand::Scale {
        service_id: external,
        expected_version: version,
        replicas,
    };
    if let Err((s, m)) = dispatch(state, job, cluster_id, &cmd).await {
        return Outcome {
            status: s,
            error: Some(m),
            progress: json!({"phase": "dispatch"}),
        };
    }
    let started = Utc::now();
    loop {
        let (running,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM tasks WHERE service_id = $1 AND state = 'running' AND desired_state = 'running'",
        )
        .bind(service_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or((0,));
        let elapsed = (Utc::now() - started).num_seconds();
        set_progress(state, job, json!({"phase": "converging", "desired": replicas, "running": running, "elapsed_secs": elapsed})).await;
        if running == replicas {
            return ok(json!({"phase": "converged", "desired": replicas, "running": running}));
        }
        if elapsed >= state.cfg.convergence_secs {
            let failures: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
                "SELECT external_id, state, message, error FROM tasks WHERE service_id = $1 AND (state IN ('failed','rejected','orphaned') OR error IS NOT NULL)",
            )
            .bind(service_id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
            return Outcome {
                status: "partial",
                error: Some(format!("{running} of {replicas} tasks running after {elapsed}s")),
                progress: json!({"phase": "partial", "desired": replicas, "running": running,
                    "task_failures": failures.into_iter().map(|(id, s, m, e)| json!({"task": id, "state": s, "message": m, "error": e})).collect::<Vec<_>>()}),
            };
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn run_availability(state: &AppState, job: Uuid, change: &ChangeRow) -> Outcome {
    let Some(cluster_id) = change.cluster_id else {
        return fail("change lacks cluster", json!({}));
    };
    let node_id: Uuid = match change.resource_id.parse() {
        Ok(n) => n,
        Err(_) => return fail("invalid node id", json!({})),
    };
    let row: Option<(String, i64, String)> = sqlx::query_as("SELECT external_id, spec_version, role FROM nodes WHERE id = $1 AND removed_at IS NULL")
        .bind(node_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some((external, version, role)) = row else {
        return fail("node no longer exists", json!({}));
    };
    if version != change.base_version {
        return fail(format!("stale node version: expected {}, live {version}", change.base_version), json!({}));
    }
    let target = if change.kind == "drain" { "drain" } else { "active" };
    if target == "drain" {
        if role == "manager" {
            return fail("manager nodes cannot be drained", json!({}));
        }
        match crate::api::swarm::drain_preview_for(state, cluster_id, node_id).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return fail(format!("drain preview no longer passes: {e}"), json!({})),
            Err(_) => return fail("drain preview failed", json!({})),
        }
    }
    if let Err(e) = preflight_cluster(state, cluster_id).await {
        return fail(e, json!({}));
    }
    let cmd = AgentCommand::SetAvailability {
        node_id: external,
        expected_version: version,
        availability: target.into(),
    };
    if let Err((s, m)) = dispatch(state, job, cluster_id, &cmd).await {
        return Outcome {
            status: s,
            error: Some(m),
            progress: json!({}),
        };
    }
    let deadline = Utc::now() + chrono::Duration::seconds(state.cfg.convergence_secs);
    loop {
        let (avail,): (String,) = sqlx::query_as("SELECT availability FROM nodes WHERE id = $1")
            .bind(node_id)
            .fetch_one(&state.db)
            .await
            .unwrap_or(("unknown".into(),));
        if avail == target {
            let note = if target == "active" {
                "Node is Active again; Swarm does not immediately rebalance existing tasks"
            } else {
                "Node drained; standalone containers are unaffected"
            };
            return ok(json!({"phase": "applied", "availability": avail, "note": note}));
        }
        if Utc::now() > deadline {
            return Outcome {
                status: "partial",
                error: Some(format!("node availability still {avail}")),
                progress: json!({"phase": "waiting"}),
            };
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn run_service_update(state: &AppState, job: Uuid, change: &ChangeRow) -> Outcome {
    let (Some(cluster_id), Some(service_id)) = (change.cluster_id, change.service_id) else {
        return fail("change lacks cluster or service", json!({}));
    };
    let row: Option<(String, i64)> = sqlx::query_as("SELECT external_id, spec_version FROM services WHERE id = $1 AND removed_at IS NULL")
        .bind(service_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some((external, version)) = row else {
        return fail("service no longer exists", json!({}));
    };
    if version != change.base_version {
        return fail(format!("stale service version: expected {}, live {version}", change.base_version), json!({}));
    }
    if let Err(e) = preflight_cluster(state, cluster_id).await {
        return fail(e, json!({}));
    }
    let rollback = change.kind == "service_rollback";
    let cmd = if rollback {
        AgentCommand::RollbackService {
            service_id: external,
            expected_version: version,
        }
    } else {
        AgentCommand::UpdateImage {
            service_id: external,
            expected_version: version,
            image: change.payload.get("image").and_then(Value::as_str).unwrap_or_default().to_string(),
        }
    };
    if let Err((s, m)) = dispatch(state, job, cluster_id, &cmd).await {
        return Outcome {
            status: s,
            error: Some(m),
            progress: json!({}),
        };
    }
    let started = Utc::now();
    loop {
        let (upd, msg, spec): (Option<String>, Option<String>, i64) =
            sqlx::query_as("SELECT update_state, update_message, spec_version FROM services WHERE id = $1")
                .bind(service_id)
                .fetch_one(&state.db)
                .await
                .unwrap_or((None, None, version));
        let elapsed = (Utc::now() - started).num_seconds();
        set_progress(state, job, json!({"phase": "rolling", "update_state": upd, "elapsed_secs": elapsed})).await;
        match upd.as_deref() {
            Some("completed") | Some("rollback_completed") if spec > version => {
                return ok(json!({"phase": "completed", "update_state": upd, "note": "Service rollback restores the previous service spec only; it does not restore application data"}));
            }
            Some("paused") | Some("rollback_paused") => {
                let errors: Vec<(String, Option<String>)> =
                    sqlx::query_as("SELECT external_id, COALESCE(error, message) FROM tasks WHERE service_id = $1 AND state IN ('failed','rejected')")
                        .bind(service_id)
                        .fetch_all(&state.db)
                        .await
                        .unwrap_or_default();
                return Outcome {
                    status: "failed",
                    error: Some(format!("rollout paused: {}", msg.unwrap_or_default())),
                    progress: json!({"phase": "paused", "task_errors": errors.into_iter().map(|(t, e)| json!({"task": t, "error": e})).collect::<Vec<_>>()}),
                };
            }
            _ => {}
        }
        if elapsed >= state.cfg.convergence_secs {
            return Outcome {
                status: "partial",
                error: Some(format!("rollout not complete after {elapsed}s")),
                progress: json!({"phase": "partial", "update_state": upd}),
            };
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn run_activate(state: &AppState, change: &ChangeRow) -> Outcome {
    let Some(gateway_id) = change.gateway_id else {
        return fail("change lacks gateway", json!({}));
    };
    match crate::api::changes::eligible_approvers(&state.db).await {
        Ok(n) if n >= 2 => {}
        Ok(n) => return fail(format!("production activation requires two eligible accounts; {n} found"), json!({})),
        Err(e) => return fail(e.to_string(), json!({})),
    }
    match sqlx::query("UPDATE gateways SET environment = 'production', version = version + 1 WHERE id = $1")
        .bind(gateway_id)
        .execute(&state.db)
        .await
    {
        Ok(_) => ok(json!({"phase": "activated", "environment": "production"})),
        Err(e) => fail(e.to_string(), json!({})),
    }
}
