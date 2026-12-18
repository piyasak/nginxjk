//! Docker Swarm safety rules: quorum (SW-05), scaling (SW-03) and drain preview (SW-04).

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------- quorum (SW-05)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagerView {
    pub node_id: String,
    /// `None` when the manager state is unknown.
    pub reachable: Option<bool>,
    pub leader: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuorumStatus {
    Healthy,
    AtRisk,
    Lost,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuorumReport {
    pub managers: usize,
    pub majority: usize,
    pub reachable: usize,
    pub status: QuorumStatus,
    pub mutation_allowed: bool,
    pub message: String,
}

pub fn majority(n: usize) -> usize {
    n / 2 + 1
}

pub fn evaluate_quorum(managers: &[ManagerView]) -> QuorumReport {
    let n = managers.len();
    let maj = majority(n);
    let unknown_state = managers.iter().any(|m| m.reachable.is_none());
    let reachable = managers.iter().filter(|m| m.reachable == Some(true)).count();
    let leaders = managers.iter().filter(|m| m.leader == Some(true)).count();
    let unknown_leader = managers.iter().any(|m| m.leader.is_none()) || leaders != 1;
    let (status, allowed, message) = if n == 0 || unknown_state || unknown_leader {
        (
            QuorumStatus::Unknown,
            false,
            "Manager or leader state is unknown; mutations are blocked".to_string(),
        )
    } else if reachable < maj {
        (
            QuorumStatus::Lost,
            false,
            format!("Only {reachable} of {n} managers reachable; majority {maj} required. Changes blocked"),
        )
    } else if reachable == maj {
        (
            QuorumStatus::AtRisk,
            true,
            format!("{reachable} of {n} managers reachable; losing one more manager loses quorum"),
        )
    } else {
        (
            QuorumStatus::Healthy,
            true,
            format!("{reachable} of {n} managers reachable"),
        )
    };
    QuorumReport {
        managers: n,
        majority: maj,
        reachable,
        status,
        mutation_allowed: allowed,
        message,
    }
}

// ---------------------------------------------------------------- scaling (SW-03)

pub const DEFAULT_MAX_REPLICAS: i64 = 20;
pub const CONVERGENCE_TIMEOUT_SECS: i64 = 120;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMode {
    Replicated,
    Global,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScaleError {
    #[error("global services cannot be scaled")]
    GlobalService,
    #[error("service version {current} differs from expected {expected}")]
    StaleVersion { current: i64, expected: i64 },
    #[error("replicas must be between 1 and {max}")]
    OutOfRange { max: i64 },
}

pub fn validate_scale(
    mode: ServiceMode,
    current_version: i64,
    expected_version: i64,
    replicas: i64,
    max: i64,
) -> Result<(), ScaleError> {
    if mode == ServiceMode::Global {
        return Err(ScaleError::GlobalService);
    }
    if current_version != expected_version {
        return Err(ScaleError::StaleVersion {
            current: current_version,
            expected: expected_version,
        });
    }
    if replicas < 1 || replicas > max {
        return Err(ScaleError::OutOfRange { max });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Convergence {
    Converged,
    Pending,
    Partial,
}

pub fn convergence(desired: i64, running: i64, elapsed_secs: i64) -> Convergence {
    if running >= desired {
        Convergence::Converged
    } else if elapsed_secs >= CONVERGENCE_TIMEOUT_SECS {
        Convergence::Partial
    } else {
        Convergence::Pending
    }
}

// ---------------------------------------------------------------- drain (SW-04)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeView {
    pub node_id: String,
    pub hostname: String,
    pub role: String,
    pub availability: String,
    pub state: String,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    pub nano_cpus: Option<i64>,
    pub memory_bytes: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskView {
    pub task_id: String,
    pub service_id: String,
    pub service_name: String,
    pub node_id: Option<String>,
    pub desired_state: String,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub reserve_nano_cpus: i64,
    #[serde(default)]
    pub reserve_memory_bytes: i64,
    #[serde(default)]
    pub global: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AffectedTask {
    pub task_id: String,
    pub service_name: String,
    pub constraints: Vec<String>,
    pub eligible_nodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DrainPreview {
    pub node_id: String,
    pub affected: Vec<AffectedTask>,
    pub eligible_nodes: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DrainError {
    #[error("unknown node")]
    UnknownNode,
    #[error("manager nodes cannot be drained from RustGate")]
    ManagerDrain,
    #[error("inventory is stale; refresh before draining")]
    Stale,
    #[error("remaining capacity is unknown: {0}")]
    UnknownCapacity(String),
    #[error("insufficient eligible capacity: {0}")]
    InsufficientCapacity(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConstraintEval {
    Match,
    NoMatch,
    Unsupported,
}

fn eval_constraint(c: &str, node: &NodeView) -> ConstraintEval {
    let (lhs, rhs, eq) = if let Some((l, r)) = c.split_once("!=") {
        (l.trim(), r.trim(), false)
    } else if let Some((l, r)) = c.split_once("==") {
        (l.trim(), r.trim(), true)
    } else {
        return ConstraintEval::Unsupported;
    };
    let actual = match lhs {
        "node.role" => Some(node.role.clone()),
        "node.hostname" => Some(node.hostname.clone()),
        "node.id" => Some(node.node_id.clone()),
        l if l.starts_with("node.labels.") => {
            node.labels.get(&l["node.labels.".len()..]).cloned()
        }
        _ => return ConstraintEval::Unsupported,
    };
    let matched = actual.as_deref() == Some(rhs);
    if matched == eq {
        ConstraintEval::Match
    } else {
        ConstraintEval::NoMatch
    }
}

/// Preview the effect of draining `node_id`.
pub fn preview_drain(
    node_id: &str,
    nodes: &[NodeView],
    tasks: &[TaskView],
    stale: bool,
) -> Result<DrainPreview, DrainError> {
    if stale {
        return Err(DrainError::Stale);
    }
    let target = nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .ok_or(DrainError::UnknownNode)?;
    if target.role == "manager" {
        return Err(DrainError::ManagerDrain);
    }
    let candidates: Vec<&NodeView> = nodes
        .iter()
        .filter(|n| n.node_id != node_id && n.availability == "active" && n.state == "ready")
        .collect();
    if nodes.iter().any(|n| n.state == "unknown") {
        return Err(DrainError::UnknownCapacity("a node reports unknown state".into()));
    }

    // free capacity per candidate: capacity minus reservations of running tasks
    let mut free: Vec<(String, i64, i64)> = Vec::new();
    for n in &candidates {
        let (Some(cpu), Some(mem)) = (n.nano_cpus, n.memory_bytes) else {
            return Err(DrainError::UnknownCapacity(format!(
                "node {} does not report resources",
                n.hostname
            )));
        };
        let used: (i64, i64) = tasks
            .iter()
            .filter(|t| t.node_id.as_deref() == Some(&n.node_id) && t.desired_state == "running")
            .fold((0, 0), |acc, t| (acc.0 + t.reserve_nano_cpus, acc.1 + t.reserve_memory_bytes));
        free.push((n.node_id.clone(), cpu - used.0, mem - used.1));
    }

    let mut affected = Vec::new();
    let moving: Vec<&TaskView> = tasks
        .iter()
        .filter(|t| t.node_id.as_deref() == Some(node_id) && t.desired_state == "running")
        .collect();
    for t in &moving {
        if t.global {
            // global tasks stop on the drained node; they are not rescheduled elsewhere
            affected.push(AffectedTask {
                task_id: t.task_id.clone(),
                service_name: t.service_name.clone(),
                constraints: t.constraints.clone(),
                eligible_nodes: vec![],
            });
            continue;
        }
        let mut eligible = Vec::new();
        for n in &candidates {
            let mut ok = true;
            for c in &t.constraints {
                match eval_constraint(c, n) {
                    ConstraintEval::Match => {}
                    ConstraintEval::NoMatch => ok = false,
                    ConstraintEval::Unsupported => {
                        return Err(DrainError::UnknownCapacity(format!(
                            "constraint '{c}' cannot be evaluated"
                        )))
                    }
                }
            }
            if ok {
                eligible.push(n.node_id.clone());
            }
        }
        if eligible.is_empty() {
            return Err(DrainError::InsufficientCapacity(format!(
                "task {} of {} has no eligible node",
                t.task_id, t.service_name
            )));
        }
        // greedy placement against reservations
        let slot = free.iter_mut().find(|(id, cpu, mem)| {
            eligible.contains(id) && *cpu >= t.reserve_nano_cpus && *mem >= t.reserve_memory_bytes
        });
        match slot {
            Some(s) => {
                s.1 -= t.reserve_nano_cpus;
                s.2 -= t.reserve_memory_bytes;
            }
            None => {
                return Err(DrainError::InsufficientCapacity(format!(
                    "task {} of {} does not fit the remaining reservations",
                    t.task_id, t.service_name
                )))
            }
        }
        affected.push(AffectedTask {
            task_id: t.task_id.clone(),
            service_name: t.service_name.clone(),
            constraints: t.constraints.clone(),
            eligible_nodes: eligible,
        });
    }
    Ok(DrainPreview {
        node_id: node_id.to_string(),
        affected,
        eligible_nodes: candidates.len(),
        warnings: vec![
            "Standalone containers on this node are not affected by drain.".into(),
            "Setting the node back to Active does not immediately rebalance existing tasks.".into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(id: &str, reachable: Option<bool>, leader: bool) -> ManagerView {
        ManagerView {
            node_id: id.into(),
            reachable,
            leader: Some(leader),
        }
    }

    #[test]
    fn sw05_majority_formula() {
        assert_eq!(majority(1), 1);
        assert_eq!(majority(3), 2);
        assert_eq!(majority(5), 3);
        assert_eq!(majority(4), 3);
    }

    #[test]
    fn sw05_three_manager_fixture() {
        let all = evaluate_quorum(&[m("a", Some(true), true), m("b", Some(true), false), m("c", Some(true), false)]);
        assert_eq!(all.status, QuorumStatus::Healthy);
        let two = evaluate_quorum(&[m("a", Some(true), true), m("b", Some(true), false), m("c", Some(false), false)]);
        assert_eq!(two.status, QuorumStatus::AtRisk);
        assert!(two.mutation_allowed);
        let one = evaluate_quorum(&[m("a", Some(true), true), m("b", Some(false), false), m("c", Some(false), false)]);
        assert_eq!(one.status, QuorumStatus::Lost);
        assert!(!one.mutation_allowed);
    }

    #[test]
    fn sw05_unknown_state_blocks_mutation() {
        let r = evaluate_quorum(&[m("a", Some(true), true), m("b", None, false), m("c", Some(true), false)]);
        assert_eq!(r.status, QuorumStatus::Unknown);
        assert!(!r.mutation_allowed);
        let no_leader = evaluate_quorum(&[m("a", Some(true), false), m("b", Some(true), false), m("c", Some(true), false)]);
        assert_eq!(no_leader.status, QuorumStatus::Unknown);
    }

    #[test]
    fn sw03_scale_validation() {
        assert_eq!(validate_scale(ServiceMode::Global, 1, 1, 2, 20), Err(ScaleError::GlobalService));
        assert!(matches!(validate_scale(ServiceMode::Replicated, 2, 1, 2, 20), Err(ScaleError::StaleVersion { .. })));
        assert_eq!(validate_scale(ServiceMode::Replicated, 1, 1, 0, 20), Err(ScaleError::OutOfRange { max: 20 }));
        assert_eq!(validate_scale(ServiceMode::Replicated, 1, 1, 21, 20), Err(ScaleError::OutOfRange { max: 20 }));
        assert!(validate_scale(ServiceMode::Replicated, 1, 1, 3, 20).is_ok());
    }

    #[test]
    fn sw03_convergence() {
        assert_eq!(convergence(3, 2, 10), Convergence::Pending);
        assert_eq!(convergence(3, 3, 10), Convergence::Converged);
        assert_eq!(convergence(3, 2, 120), Convergence::Partial);
    }

    fn node(id: &str, role: &str, cpu: Option<i64>) -> NodeView {
        NodeView {
            node_id: id.into(),
            hostname: id.into(),
            role: role.into(),
            availability: "active".into(),
            state: "ready".into(),
            labels: Default::default(),
            nano_cpus: cpu,
            memory_bytes: cpu.map(|_| 8 << 30),
        }
    }

    fn task(id: &str, node: &str, constraints: &[&str], cpu: i64) -> TaskView {
        TaskView {
            task_id: id.into(),
            service_id: "s".into(),
            service_name: "web".into(),
            node_id: Some(node.into()),
            desired_state: "running".into(),
            constraints: constraints.iter().map(|s| s.to_string()).collect(),
            reserve_nano_cpus: cpu,
            reserve_memory_bytes: 0,
            global: false,
        }
    }

    #[test]
    fn sw04_rejects_manager_and_stale() {
        let nodes = vec![node("m1", "manager", Some(4_000_000_000)), node("w1", "worker", Some(4_000_000_000))];
        assert_eq!(preview_drain("m1", &nodes, &[], false), Err(DrainError::ManagerDrain));
        assert_eq!(preview_drain("w1", &nodes, &[], true), Err(DrainError::Stale));
    }

    #[test]
    fn sw04_capacity_checks() {
        let nodes = vec![
            node("m1", "manager", Some(4_000_000_000)),
            node("w1", "worker", Some(4_000_000_000)),
            node("w2", "worker", Some(1_000_000_000)),
        ];
        let tasks = vec![task("t1", "w1", &["node.role==worker"], 500_000_000)];
        let p = preview_drain("w1", &nodes, &tasks, false).unwrap();
        assert_eq!(p.affected.len(), 1);
        assert_eq!(p.affected[0].eligible_nodes, vec!["w2".to_string()]);
        assert!(p.warnings.iter().any(|w| w.contains("Standalone")));

        let big = vec![task("t1", "w1", &["node.role==worker"], 2_000_000_000)];
        assert!(matches!(preview_drain("w1", &nodes, &big, false), Err(DrainError::InsufficientCapacity(_))));

        let pinned = vec![task("t1", "w1", &["node.hostname==w1"], 0)];
        assert!(matches!(preview_drain("w1", &nodes, &pinned, false), Err(DrainError::InsufficientCapacity(_))));

        let weird = vec![task("t1", "w1", &["engine.labels.x==y"], 0)];
        assert!(matches!(preview_drain("w1", &nodes, &weird, false), Err(DrainError::UnknownCapacity(_))));

        let unknown = vec![node("m1", "manager", None), node("w1", "worker", Some(1)), node("w2", "worker", None)];
        assert!(matches!(preview_drain("w1", &unknown, &[], false), Err(DrainError::UnknownCapacity(_))));
    }
}
