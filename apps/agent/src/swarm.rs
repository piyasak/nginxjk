//! Typed Swarm interface with two implementations kept apart:
//! - [`DockerSwarm`]: the real adapter (Docker Engine API via Bollard). It connects only
//!   to an explicitly configured endpoint; there is no default socket discovery.
//! - [`FixtureSwarm`]: an in-memory simulation for the demo profile. Everything it
//!   reports carries `simulated = true` and the controller refuses it for real clusters.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use rustgate_contracts::agent::{Inventory, NetworkInfo, NodeInfo, PublishedPort, ServiceInfo, TaskInfo};

#[async_trait]
pub trait SwarmApi: Send + Sync {
    async fn inventory(&self) -> anyhow::Result<Inventory>;
    async fn scale(&self, service_id: &str, expected_version: i64, replicas: i64) -> anyhow::Result<()>;
    async fn set_availability(&self, node_id: &str, expected_version: i64, availability: &str) -> anyhow::Result<()>;
    async fn update_image(&self, service_id: &str, expected_version: i64, image: &str) -> anyhow::Result<()>;
    async fn rollback_service(&self, service_id: &str, expected_version: i64) -> anyhow::Result<()>;
}

#[derive(Debug)]
pub struct StaleVersion {
    pub expected: i64,
    pub live: i64,
}

impl std::error::Error for StaleVersion {}

impl std::fmt::Display for StaleVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stale version: expected {}, live {}", self.expected, self.live)
    }
}

// ------------------------------------------------------------------ real adapter

pub struct DockerSwarm {
    docker: bollard::Docker,
}

impl DockerSwarm {
    /// Connect to an explicitly given endpoint: `unix:///path/to/docker.sock` or
    /// `tcp://host:port` (use only on a protected network or via a socket proxy).
    pub fn connect(endpoint: &str) -> anyhow::Result<Self> {
        let docker = if let Some(path) = endpoint.strip_prefix("unix://") {
            bollard::Docker::connect_with_unix(path, 30, bollard::API_DEFAULT_VERSION)?
        } else if endpoint.starts_with("tcp://") || endpoint.starts_with("http://") {
            bollard::Docker::connect_with_http(endpoint, 30, bollard::API_DEFAULT_VERSION)?
        } else {
            anyhow::bail!("unsupported Docker endpoint '{endpoint}': use unix:// or tcp://");
        };
        Ok(Self { docker })
    }

    async fn service_version(&self, id: &str) -> anyhow::Result<(bollard::models::Service, i64)> {
        let s = self.docker.inspect_service(id, None::<bollard::query_parameters::InspectServiceOptions>).await?;
        let v = s.version.as_ref().and_then(|v| v.index).unwrap_or(0) as i64;
        Ok((s, v))
    }

    async fn update(
        &self,
        id: &str,
        expected: i64,
        rollback: bool,
        f: impl FnOnce(&mut bollard::models::ServiceSpec),
    ) -> anyhow::Result<()> {
        let (svc, live) = self.service_version(id).await?;
        if live != expected {
            return Err(StaleVersion { expected, live }.into());
        }
        let mut spec = svc.spec.unwrap_or_default();
        f(&mut spec);
        let mut opts = bollard::query_parameters::UpdateServiceOptionsBuilder::new().version(live as i32);
        if rollback {
            opts = opts.rollback("previous");
        }
        self.docker.update_service(id, spec, opts.build(), None).await?;
        Ok(())
    }
}

fn s<T: ToString>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

#[async_trait]
impl SwarmApi for DockerSwarm {
    async fn inventory(&self) -> anyhow::Result<Inventory> {
        let swarm = self.docker.inspect_swarm().await?;
        let nodes = self.docker.list_nodes(None::<bollard::query_parameters::ListNodesOptions>).await?;
        let services = self.docker.list_services(None::<bollard::query_parameters::ListServicesOptions>).await?;
        let tasks = self.docker.list_tasks(None::<bollard::query_parameters::ListTasksOptions>).await?;
        let networks = self.docker.list_networks(None::<bollard::query_parameters::ListNetworksOptions>).await?;
        let nodes = nodes
            .into_iter()
            .map(|n| {
                let spec = n.spec.unwrap_or_default();
                let desc = n.description.unwrap_or_default();
                let res = desc.resources.unwrap_or_default();
                let status = n.status.unwrap_or_default();
                let mgr = n.manager_status;
                NodeInfo {
                    external_id: n.id.unwrap_or_default(),
                    hostname: desc.hostname.unwrap_or_default(),
                    role: s(spec.role),
                    availability: s(spec.availability),
                    state: s(status.state),
                    manager_reachability: mgr.as_ref().and_then(|m| m.reachability.map(|r| r.to_string())),
                    leader: mgr.as_ref().and_then(|m| m.leader).unwrap_or(false),
                    version: n.version.and_then(|v| v.index).unwrap_or(0) as i64,
                    nano_cpus: res.nano_cpus,
                    memory_bytes: res.memory_bytes,
                    labels: spec.labels.unwrap_or_default().into_iter().collect::<BTreeMap<_, _>>(),
                    engine_version: desc.engine.and_then(|e| e.engine_version),
                    address: status.addr,
                }
            })
            .collect();
        let services = services
            .into_iter()
            .map(|svc| {
                let spec = svc.spec.unwrap_or_default();
                let tt = spec.task_template.unwrap_or_default();
                let mode = spec.mode.unwrap_or_default();
                let (mode_s, replicas) = if let Some(r) = mode.replicated {
                    ("replicated", r.replicas)
                } else if mode.global.is_some() {
                    ("global", None)
                } else {
                    ("other", None)
                };
                let reservations = tt.resources.and_then(|r| r.reservations).unwrap_or_default();
                let ports = svc
                    .endpoint
                    .and_then(|e| e.ports)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|p| {
                        Some(PublishedPort {
                            protocol: s(p.protocol),
                            target_port: u16::try_from(p.target_port?).ok()?,
                            published_port: u16::try_from(p.published_port?).ok()?,
                            mode: s(p.publish_mode),
                        })
                    })
                    .collect();
                let networks = tt.networks.or(spec.networks).unwrap_or_default().into_iter().filter_map(|n| n.target).collect();
                let update = svc.update_status;
                ServiceInfo {
                    external_id: svc.id.unwrap_or_default(),
                    name: spec.name.unwrap_or_default(),
                    mode: mode_s.into(),
                    replicas,
                    version: svc.version.and_then(|v| v.index).unwrap_or(0) as i64,
                    image: tt.container_spec.and_then(|c| c.image).unwrap_or_default(),
                    networks,
                    published_ports: ports,
                    constraints: tt.placement.and_then(|p| p.constraints).unwrap_or_default(),
                    reserve_nano_cpus: reservations.nano_cpus.unwrap_or(0),
                    reserve_memory_bytes: reservations.memory_bytes.unwrap_or(0),
                    labels: spec.labels.unwrap_or_default().into_iter().collect(),
                    update_state: update.as_ref().and_then(|u| u.state.map(|x| x.to_string())),
                    update_message: update.and_then(|u| u.message),
                    // The Engine API model used here omits PreviousSpec; the controller
                    // derives the previous image from its own service history.
                    previous_image: None,
                }
            })
            .collect();
        let tasks = tasks
            .into_iter()
            .map(|t| {
                let st = t.status.unwrap_or_default();
                TaskInfo {
                    external_id: t.id.unwrap_or_default(),
                    service_external_id: t.service_id.unwrap_or_default(),
                    node_external_id: t.node_id,
                    slot: t.slot,
                    desired_state: s(t.desired_state),
                    state: s(st.state),
                    message: st.message,
                    error: st.err,
                    container_id: st.container_status.and_then(|c| c.container_id),
                    image: t.spec.and_then(|s| s.container_spec).and_then(|c| c.image),
                    updated_at: t
                        .updated_at
                        .and_then(|d| chrono::DateTime::parse_from_rfc3339(&d).ok())
                        .map(|d| d.with_timezone(&chrono::Utc)),
                    addresses: vec![],
                }
            })
            .collect();
        let networks = networks
            .into_iter()
            .filter(|n| n.scope.as_deref() == Some("swarm"))
            .map(|n| NetworkInfo {
                external_id: n.id.unwrap_or_default(),
                name: n.name.unwrap_or_default(),
                driver: n.driver.unwrap_or_default(),
                scope: n.scope.unwrap_or_default(),
                attachable: n.attachable.unwrap_or(false),
            })
            .collect();
        Ok(Inventory {
            swarm_id: swarm.id.unwrap_or_default(),
            collected_at: chrono::Utc::now(),
            nodes,
            services,
            tasks,
            networks,
            simulated: false,
        })
    }

    async fn scale(&self, service_id: &str, expected_version: i64, replicas: i64) -> anyhow::Result<()> {
        self.update(service_id, expected_version, false, |spec| {
            let mode = spec.mode.get_or_insert_with(Default::default);
            let r = mode.replicated.get_or_insert_with(Default::default);
            r.replicas = Some(replicas);
        })
        .await
    }

    async fn set_availability(&self, node_id: &str, expected_version: i64, availability: &str) -> anyhow::Result<()> {
        let node = self.docker.inspect_node(node_id).await?;
        let live = node.version.as_ref().and_then(|v| v.index).unwrap_or(0) as i64;
        if live != expected_version {
            return Err(StaleVersion { expected: expected_version, live }.into());
        }
        let mut spec = node.spec.unwrap_or_default();
        spec.availability = Some(availability.parse().map_err(|e: String| anyhow::anyhow!(e))?);
        let opts = bollard::query_parameters::UpdateNodeOptionsBuilder::new().version(live).build();
        self.docker.update_node(node_id, spec, opts).await?;
        Ok(())
    }

    async fn update_image(&self, service_id: &str, expected_version: i64, image: &str) -> anyhow::Result<()> {
        let image = image.to_string();
        self.update(service_id, expected_version, false, move |spec| {
            let tt = spec.task_template.get_or_insert_with(Default::default);
            let cs = tt.container_spec.get_or_insert_with(Default::default);
            cs.image = Some(image);
            // One task at a time, stop on failure (pilot rollout policy).
            let uc = spec.update_config.get_or_insert_with(Default::default);
            uc.parallelism = Some(1);
            uc.failure_action = Some(bollard::models::ServiceSpecUpdateConfigFailureActionEnum::PAUSE);
        })
        .await
    }

    async fn rollback_service(&self, service_id: &str, expected_version: i64) -> anyhow::Result<()> {
        self.update(service_id, expected_version, true, |_| {}).await
    }
}

// ------------------------------------------------------------------ demo fixture

/// In-memory Swarm for the demo profile. Clearly simulated; never used in pilot.
pub struct FixtureSwarm {
    inner: Mutex<Inventory>,
}

impl FixtureSwarm {
    pub fn new(inv: Inventory) -> Self {
        let mut inv = inv;
        inv.simulated = true;
        Self { inner: Mutex::new(inv) }
    }

    pub fn from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        Ok(Self::new(serde_json::from_slice(&std::fs::read(path)?)?))
    }

    /// Built-in three-node demo fixture.
    pub fn demo() -> Self {
        let node = |id: &str, host: &str, role: &str, leader: bool| NodeInfo {
            external_id: id.into(),
            hostname: host.into(),
            role: role.into(),
            availability: "active".into(),
            state: "ready".into(),
            manager_reachability: (role == "manager").then(|| "reachable".into()),
            leader,
            version: 10,
            nano_cpus: Some(4_000_000_000),
            memory_bytes: Some(8 << 30),
            labels: BTreeMap::new(),
            engine_version: Some("fixture".into()),
            address: Some(format!("192.0.2.{}", id.len() + host.len())),
        };
        let svc = |id: &str, name: &str, replicas: Option<i64>, image: &str, port: Option<u16>| ServiceInfo {
            external_id: id.into(),
            name: name.into(),
            mode: if replicas.is_some() { "replicated" } else { "global" }.into(),
            replicas,
            version: 20,
            image: image.into(),
            networks: vec!["demo-net".into()],
            published_ports: port
                .map(|p| vec![PublishedPort { protocol: "tcp".into(), target_port: 8080, published_port: p, mode: "ingress".into() }])
                .unwrap_or_default(),
            constraints: vec![],
            reserve_nano_cpus: 250_000_000,
            reserve_memory_bytes: 256 << 20,
            labels: BTreeMap::new(),
            update_state: None,
            update_message: None,
            previous_image: None,
        };
        let mut inv = Inventory {
            swarm_id: "fixture-swarm".into(),
            collected_at: chrono::Utc::now(),
            nodes: vec![
                node("mgr1", "demo-manager-1", "manager", true),
                node("wrk1", "demo-worker-1", "worker", false),
                node("wrk2", "demo-worker-2", "worker", false),
            ],
            services: vec![
                svc(
                    "svc-web",
                    "demo_web",
                    Some(2),
                    "registry.example/demo-web@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    Some(30080),
                ),
                svc(
                    "svc-api",
                    "demo_api",
                    Some(3),
                    "registry.example/demo-api@sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    None,
                ),
                svc(
                    "svc-mon",
                    "demo_monitor",
                    None,
                    "registry.example/demo-monitor@sha256:3333333333333333333333333333333333333333333333333333333333333333",
                    None,
                ),
            ],
            tasks: vec![],
            networks: vec![NetworkInfo {
                external_id: "net-demo".into(),
                name: "demo-net".into(),
                driver: "overlay".into(),
                scope: "swarm".into(),
                attachable: true,
            }],
            simulated: true,
        };
        let ids: Vec<String> = inv.services.iter().map(|s| s.external_id.clone()).collect();
        for id in ids {
            reschedule(&mut inv, &id);
        }
        Self::new(inv)
    }
}

/// Recompute fixture tasks for one service across active worker/manager nodes.
fn reschedule(inv: &mut Inventory, service_id: &str) {
    let Some(svc) = inv.services.iter().find(|s| s.external_id == service_id).cloned() else { return };
    inv.tasks.retain(|t| t.service_external_id != service_id || t.desired_state != "running");
    let active: Vec<String> =
        inv.nodes.iter().filter(|n| n.availability == "active" && n.state == "ready").map(|n| n.external_id.clone()).collect();
    let placements: Vec<String> = match svc.replicas {
        Some(r) => (0..r.max(0) as usize).filter_map(|i| active.get(i % active.len().max(1)).cloned()).collect(),
        None => active.clone(),
    };
    for (i, node) in placements.into_iter().enumerate() {
        inv.tasks.push(TaskInfo {
            external_id: format!("{service_id}-v{}-{i}", svc.version),
            service_external_id: service_id.into(),
            node_external_id: Some(node),
            slot: svc.replicas.map(|_| i as i64 + 1),
            desired_state: "running".into(),
            state: "running".into(),
            message: Some("simulated".into()),
            error: None,
            container_id: None,
            image: Some(svc.image.clone()),
            updated_at: Some(chrono::Utc::now()),
            addresses: vec![],
        });
    }
}

#[async_trait]
impl SwarmApi for FixtureSwarm {
    async fn inventory(&self) -> anyhow::Result<Inventory> {
        let mut inv = self.inner.lock().unwrap().clone();
        inv.collected_at = chrono::Utc::now();
        inv.simulated = true;
        Ok(inv)
    }

    async fn scale(&self, service_id: &str, expected_version: i64, replicas: i64) -> anyhow::Result<()> {
        let mut inv = self.inner.lock().unwrap();
        let svc = inv.services.iter_mut().find(|s| s.external_id == service_id).ok_or_else(|| anyhow::anyhow!("unknown service"))?;
        if svc.version != expected_version {
            return Err(StaleVersion { expected: expected_version, live: svc.version }.into());
        }
        anyhow::ensure!(svc.mode == "replicated", "global services cannot be scaled");
        svc.replicas = Some(replicas);
        svc.version += 1;
        reschedule(&mut inv, service_id);
        Ok(())
    }

    async fn set_availability(&self, node_id: &str, expected_version: i64, availability: &str) -> anyhow::Result<()> {
        let mut inv = self.inner.lock().unwrap();
        let node = inv.nodes.iter_mut().find(|n| n.external_id == node_id).ok_or_else(|| anyhow::anyhow!("unknown node"))?;
        if node.version != expected_version {
            return Err(StaleVersion { expected: expected_version, live: node.version }.into());
        }
        anyhow::ensure!(matches!(availability, "active" | "drain" | "pause"), "invalid availability");
        node.availability = availability.into();
        node.version += 1;
        let ids: Vec<String> = inv.services.iter().map(|s| s.external_id.clone()).collect();
        for id in ids {
            reschedule(&mut inv, &id);
        }
        Ok(())
    }

    async fn update_image(&self, service_id: &str, expected_version: i64, image: &str) -> anyhow::Result<()> {
        let mut inv = self.inner.lock().unwrap();
        let svc = inv.services.iter_mut().find(|s| s.external_id == service_id).ok_or_else(|| anyhow::anyhow!("unknown service"))?;
        if svc.version != expected_version {
            return Err(StaleVersion { expected: expected_version, live: svc.version }.into());
        }
        svc.previous_image = Some(std::mem::replace(&mut svc.image, image.to_string()));
        svc.version += 1;
        svc.update_state = Some("completed".into());
        reschedule(&mut inv, service_id);
        Ok(())
    }

    async fn rollback_service(&self, service_id: &str, expected_version: i64) -> anyhow::Result<()> {
        let mut inv = self.inner.lock().unwrap();
        let svc = inv.services.iter_mut().find(|s| s.external_id == service_id).ok_or_else(|| anyhow::anyhow!("unknown service"))?;
        if svc.version != expected_version {
            return Err(StaleVersion { expected: expected_version, live: svc.version }.into());
        }
        let prev = svc.previous_image.take().ok_or_else(|| anyhow::anyhow!("no previous spec"))?;
        svc.previous_image = Some(std::mem::replace(&mut svc.image, prev));
        svc.version += 1;
        svc.update_state = Some("rollback_completed".into());
        reschedule(&mut inv, service_id);
        Ok(())
    }
}

/// Count running tasks per node (used in logs and tests).
pub fn running_by_node(inv: &Inventory) -> HashMap<String, usize> {
    let mut m = HashMap::new();
    for t in inv.tasks.iter().filter(|t| t.state == "running") {
        if let Some(n) = &t.node_external_id {
            *m.entry(n.clone()).or_insert(0) += 1;
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fixture_is_always_simulated_and_versions_guard_writes() {
        let f = FixtureSwarm::demo();
        let inv = f.inventory().await.unwrap();
        assert!(inv.simulated);
        assert_eq!(inv.tasks.iter().filter(|t| t.service_external_id == "svc-web").count(), 2);
        assert!(f.scale("svc-web", 19, 3).await.unwrap_err().to_string().contains("stale"));
        f.scale("svc-web", 20, 3).await.unwrap();
        let inv = f.inventory().await.unwrap();
        assert_eq!(inv.tasks.iter().filter(|t| t.service_external_id == "svc-web").count(), 3);
        assert!(f.scale("svc-mon", 20, 2).await.is_err(), "global services cannot scale");
    }

    #[tokio::test]
    async fn fixture_drain_moves_tasks_off_node() {
        let f = FixtureSwarm::demo();
        f.set_availability("wrk1", 10, "drain").await.unwrap();
        let inv = f.inventory().await.unwrap();
        assert_eq!(running_by_node(&inv).get("wrk1"), None);
    }

    #[test]
    fn docker_adapter_requires_explicit_endpoint_scheme() {
        assert!(DockerSwarm::connect("/var/run/docker.sock").is_err());
        assert!(DockerSwarm::connect("npipe:////./pipe/docker").is_err());
    }
}
