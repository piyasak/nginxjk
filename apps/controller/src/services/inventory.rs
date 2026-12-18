//! Agent inventory reconciliation (SW-01) with change detection feeding SOC rules
//! (SWM-01 new managers, EXP-01 new published ports).

use std::collections::{HashMap, HashSet};

use rustgate_contracts::agent::Inventory;
use rustgate_contracts::events::EventEnvelope;
use rustgate_domain::redact::redact_json;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::services::soc;
use crate::state::AppState;

pub async fn apply(state: &AppState, cluster_id: Uuid, agent_id: Uuid, inv: Inventory) -> ApiResult<()> {
    let (simulated_cluster, known_swarm): (bool, Option<String>) =
        sqlx::query_as("SELECT simulated, swarm_id FROM clusters WHERE id = $1").bind(cluster_id).fetch_one(&state.db).await?;
    if inv.simulated && !simulated_cluster {
        return Err(ApiError::invalid("simulated", "simulated inventory is rejected for a real cluster"));
    }
    if !inv.simulated && simulated_cluster {
        return Err(ApiError::invalid("simulated", "demo clusters accept only fixture inventory"));
    }
    if let Some(k) = &known_swarm {
        if k != &inv.swarm_id {
            return Err(ApiError::conflict("swarm_mismatch", "agent reports a different Swarm than the enrolled cluster"));
        }
    }
    let now = state.clock.now();
    let first_sync = known_swarm.is_none();
    let mut tx = state.db.begin().await?;

    // ---- nodes
    let existing_managers: HashSet<String> =
        sqlx::query_as::<_, (String,)>("SELECT external_id FROM nodes WHERE cluster_id = $1 AND role = 'manager' AND removed_at IS NULL")
            .bind(cluster_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|r| r.0)
            .collect();
    let mut node_ids: HashMap<String, Uuid> = HashMap::new();
    let mut new_managers = Vec::new();
    for n in &inv.nodes {
        let labels = redact_json(&serde_json::to_value(&n.labels).unwrap_or(Value::Null));
        let (id,): (Uuid,) = sqlx::query_as(
            "INSERT INTO nodes (id, cluster_id, external_id, hostname, role, availability, state, manager_reachability, leader, spec_version,
                nano_cpus, memory_bytes, labels, engine_version, address, last_seen_at, removed_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,NULL)
             ON CONFLICT (cluster_id, external_id) DO UPDATE SET hostname = EXCLUDED.hostname, role = EXCLUDED.role,
                availability = EXCLUDED.availability, state = EXCLUDED.state, manager_reachability = EXCLUDED.manager_reachability,
                leader = EXCLUDED.leader, spec_version = EXCLUDED.spec_version, nano_cpus = EXCLUDED.nano_cpus,
                memory_bytes = EXCLUDED.memory_bytes, labels = EXCLUDED.labels, engine_version = EXCLUDED.engine_version,
                address = EXCLUDED.address, last_seen_at = EXCLUDED.last_seen_at, removed_at = NULL
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(cluster_id)
        .bind(&n.external_id)
        .bind(&n.hostname)
        .bind(&n.role)
        .bind(&n.availability)
        .bind(&n.state)
        .bind(&n.manager_reachability)
        .bind(n.leader)
        .bind(n.version)
        .bind(n.nano_cpus)
        .bind(n.memory_bytes)
        .bind(labels)
        .bind(&n.engine_version)
        .bind(&n.address)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        node_ids.insert(n.external_id.clone(), id);
        if n.role == "manager" && !existing_managers.contains(&n.external_id) && !first_sync {
            new_managers.push(n.clone());
        }
    }
    let seen_nodes: Vec<String> = inv.nodes.iter().map(|n| n.external_id.clone()).collect();
    sqlx::query("UPDATE nodes SET removed_at = $3 WHERE cluster_id = $1 AND removed_at IS NULL AND NOT (external_id = ANY($2))")
        .bind(cluster_id)
        .bind(&seen_nodes)
        .bind(now)
        .execute(&mut *tx)
        .await?;

    // ---- services
    let previous_ports: HashMap<String, (Value, Value)> = sqlx::query_as::<_, (String, Value, Value)>(
        "SELECT external_id, published_ports, allowed_published_ports FROM services WHERE cluster_id = $1 AND removed_at IS NULL",
    )
    .bind(cluster_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(e, p, a)| (e, (p, a)))
    .collect();
    let mut service_ids: HashMap<String, Uuid> = HashMap::new();
    let mut port_events = Vec::new();
    for s in &inv.services {
        let running = inv
            .tasks
            .iter()
            .filter(|t| t.service_external_id == s.external_id && t.state == "running" && t.desired_state == "running")
            .count() as i64;
        let ports = serde_json::to_value(&s.published_ports).unwrap_or(json!([]));
        let labels = redact_json(&serde_json::to_value(&s.labels).unwrap_or(Value::Null));
        // Baseline of allowed published ports: established at first sight of a service.
        let allowed = match previous_ports.get(&s.external_id) {
            Some((_, allowed)) => allowed.clone(),
            None => ports.clone(),
        };
        let (id,): (Uuid,) = sqlx::query_as(
            "INSERT INTO services (id, cluster_id, external_id, name, mode, replicas, spec_version, image, networks, published_ports, constraints,
                reserve_nano_cpus, reserve_memory_bytes, labels, update_state, update_message, previous_image, running_tasks, allowed_published_ports, last_seen_at, removed_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,NULL)
             ON CONFLICT (cluster_id, external_id) DO UPDATE SET name = EXCLUDED.name, mode = EXCLUDED.mode, replicas = EXCLUDED.replicas,
                spec_version = EXCLUDED.spec_version, image = EXCLUDED.image, networks = EXCLUDED.networks, published_ports = EXCLUDED.published_ports,
                constraints = EXCLUDED.constraints, reserve_nano_cpus = EXCLUDED.reserve_nano_cpus, reserve_memory_bytes = EXCLUDED.reserve_memory_bytes,
                labels = EXCLUDED.labels, update_state = EXCLUDED.update_state, update_message = EXCLUDED.update_message,
                previous_image = COALESCE(EXCLUDED.previous_image,
                    CASE WHEN services.image <> EXCLUDED.image THEN services.image ELSE services.previous_image END),
                running_tasks = EXCLUDED.running_tasks, last_seen_at = EXCLUDED.last_seen_at, removed_at = NULL
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(cluster_id)
        .bind(&s.external_id)
        .bind(&s.name)
        .bind(&s.mode)
        .bind(s.replicas)
        .bind(s.version)
        .bind(&s.image)
        .bind(json!(s.networks))
        .bind(&ports)
        .bind(json!(s.constraints))
        .bind(s.reserve_nano_cpus)
        .bind(s.reserve_memory_bytes)
        .bind(labels)
        .bind(&s.update_state)
        .bind(s.update_message.as_deref().map(rustgate_domain::redact::redact_text))
        .bind(&s.previous_image)
        .bind(running)
        .bind(&allowed)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        service_ids.insert(s.external_id.clone(), id);
        let snapshot = redact_json(&json!({
            "name": s.name, "mode": s.mode, "replicas": s.replicas, "image": s.image, "networks": s.networks,
            "published_ports": s.published_ports, "constraints": s.constraints, "labels": s.labels,
        }));
        sqlx::query(
            "INSERT INTO service_snapshots (id, service_id, spec_version, redacted_spec) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .bind(s.version)
        .bind(snapshot)
        .execute(&mut *tx)
        .await?;
        let allowed_ports: Vec<rustgate_contracts::agent::PublishedPort> = serde_json::from_value(allowed).unwrap_or_default();
        for p in &s.published_ports {
            if !allowed_ports.iter().any(|a| a.published_port == p.published_port && a.protocol == p.protocol) {
                port_events.push((id, s.name.clone(), p.clone()));
            }
        }
    }
    let seen_services: Vec<String> = inv.services.iter().map(|s| s.external_id.clone()).collect();
    sqlx::query("UPDATE services SET removed_at = $3 WHERE cluster_id = $1 AND removed_at IS NULL AND NOT (external_id = ANY($2))")
        .bind(cluster_id)
        .bind(&seen_services)
        .bind(now)
        .execute(&mut *tx)
        .await?;

    // ---- tasks
    for t in &inv.tasks {
        let Some(service_id) = service_ids.get(&t.service_external_id) else { continue };
        let node_id = t.node_external_id.as_ref().and_then(|n| node_ids.get(n)).copied();
        sqlx::query(
            "INSERT INTO tasks (id, cluster_id, external_id, service_id, node_id, slot, desired_state, state, message, error, container_id, image, addresses, updated_at, last_seen_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
             ON CONFLICT (cluster_id, external_id) DO UPDATE SET node_id = EXCLUDED.node_id, slot = EXCLUDED.slot, desired_state = EXCLUDED.desired_state,
               state = EXCLUDED.state, message = EXCLUDED.message, error = EXCLUDED.error, container_id = EXCLUDED.container_id,
               image = EXCLUDED.image, addresses = EXCLUDED.addresses, updated_at = EXCLUDED.updated_at, last_seen_at = EXCLUDED.last_seen_at",
        )
        .bind(Uuid::new_v4())
        .bind(cluster_id)
        .bind(&t.external_id)
        .bind(service_id)
        .bind(node_id)
        .bind(t.slot)
        .bind(&t.desired_state)
        .bind(&t.state)
        .bind(t.message.as_deref().map(rustgate_domain::redact::redact_text))
        .bind(t.error.as_deref().map(rustgate_domain::redact::redact_text))
        .bind(&t.container_id)
        .bind(&t.image)
        .bind(json!(t.addresses))
        .bind(t.updated_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    let seen_tasks: Vec<String> = inv.tasks.iter().map(|t| t.external_id.clone()).collect();
    sqlx::query("DELETE FROM tasks WHERE cluster_id = $1 AND NOT (external_id = ANY($2))")
        .bind(cluster_id)
        .bind(&seen_tasks)
        .execute(&mut *tx)
        .await?;

    // ---- networks
    for n in &inv.networks {
        sqlx::query(
            "INSERT INTO networks (id, cluster_id, external_id, name, driver, scope, attachable, last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT (cluster_id, external_id) DO UPDATE SET name = EXCLUDED.name, driver = EXCLUDED.driver, scope = EXCLUDED.scope,
               attachable = EXCLUDED.attachable, last_seen_at = EXCLUDED.last_seen_at",
        )
        .bind(Uuid::new_v4())
        .bind(cluster_id)
        .bind(&n.external_id)
        .bind(&n.name)
        .bind(&n.driver)
        .bind(&n.scope)
        .bind(n.attachable)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE clusters SET last_sync_at = $2, swarm_id = COALESCE(swarm_id, $3) WHERE id = $1")
        .bind(cluster_id)
        .bind(now)
        .bind(&inv.swarm_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE agents SET last_seen_at = $2 WHERE id = $1").bind(agent_id).bind(now).execute(&mut *tx).await?;
    tx.commit().await?;

    // Change detection events (outside the inventory transaction).
    let approved_refs: Vec<String> = sqlx::query_as::<_, (Value,)>("SELECT value FROM system_state WHERE key = 'approved_manager_refs'")
        .fetch_optional(&state.db)
        .await?
        .and_then(|(v,)| serde_json::from_value(v).ok())
        .unwrap_or_default();
    for m in new_managers {
        let approved = approved_refs.iter().any(|r| r == &m.external_id || r == &m.hostname);
        let mut e = soc::internal_event(
            "swarm",
            &format!("controller:inventory:{cluster_id}"),
            format!("manager-added:{}:{}", m.external_id, m.version),
            "swarm.manager_added",
            "critical",
            json!({"hostname": m.hostname, "node_external_id": m.external_id, "approved": approved, "simulated_cluster": inv.simulated}),
        );
        e.cluster_id = Some(cluster_id);
        e.node = Some(m.hostname.clone());
        soc::emit_labelled(state, e, inv.simulated).await;
    }
    for (service_id, name, p) in port_events {
        let mut e: EventEnvelope = soc::internal_event(
            "swarm",
            &format!("controller:inventory:{cluster_id}"),
            format!("port-published:{service_id}:{}:{}", p.protocol, p.published_port),
            "swarm.port_published",
            "critical",
            json!({"service_name": name, "published_port": p.published_port, "target_port": p.target_port, "protocol": p.protocol, "approved": false}),
        );
        e.cluster_id = Some(cluster_id);
        e.service_id = Some(service_id);
        soc::emit_labelled(state, e, inv.simulated).await;
    }
    state.publish("inventory", Some(cluster_id.to_string()));
    Ok(())
}

/// Seconds since last successful sync, or None if never synced.
pub async fn freshness(state: &AppState, cluster_id: Uuid) -> ApiResult<(bool, Option<chrono::DateTime<chrono::Utc>>)> {
    let (last,): (Option<chrono::DateTime<chrono::Utc>>,) = sqlx::query_as("SELECT last_sync_at FROM clusters WHERE id = $1")
        .bind(cluster_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("cluster"))?;
    let fresh = last.map(|t| (state.clock.now() - t).num_seconds() <= state.cfg.stale_after_secs).unwrap_or(false);
    Ok((fresh, last))
}

pub async fn quorum(state: &AppState, cluster_id: Uuid) -> ApiResult<rustgate_domain::swarm::QuorumReport> {
    let rows: Vec<(String, Option<String>, bool, String)> = sqlx::query_as(
        "SELECT external_id, manager_reachability, leader, state FROM nodes WHERE cluster_id = $1 AND role = 'manager' AND removed_at IS NULL",
    )
    .bind(cluster_id)
    .fetch_all(&state.db)
    .await?;
    let (fresh, _) = freshness(state, cluster_id).await?;
    let managers: Vec<rustgate_domain::swarm::ManagerView> = rows
        .into_iter()
        .map(|(id, reach, leader, _)| rustgate_domain::swarm::ManagerView {
            node_id: id,
            reachable: if !fresh {
                None
            } else {
                match reach.as_deref() {
                    Some("reachable") => Some(true),
                    Some("unreachable") => Some(false),
                    _ => None,
                }
            },
            leader: if fresh { Some(leader) } else { None },
        })
        .collect();
    Ok(rustgate_domain::swarm::evaluate_quorum(&managers))
}
