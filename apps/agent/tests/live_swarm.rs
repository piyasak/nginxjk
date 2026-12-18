//! Live Swarm integration (SW-01, SW-03, SW-04) against a DISPOSABLE lab cluster only.
//!
//! Ignored by default. `make test-swarm` runs it, and only when all guards hold:
//!   RUSTGATE_TEST_SWARM_HOST     explicit tcp:// or unix:// endpoint of a lab manager
//!                                (the default local socket is refused)
//!   RUSTGATE_TEST_SWARM_CONFIRM  must equal "disposable"
//!   a manager node labelled      rustgate.test=disposable   (set by whoever built the lab:
//!                                docker node update --label-add rustgate.test=disposable <node>)
//! Mutations touch only a replicated service labelled rustgate.test=true (scaled +1 and
//! restored) and, if present, a worker labelled rustgate.test.drainable=true (drained and
//! reactivated). The test never initializes, joins, leaves or reconfigures a swarm.
use std::time::Duration;

use rustgate_agent::swarm::{DockerSwarm, SwarmApi};

fn guarded_endpoint() -> Option<String> {
    let host = std::env::var("RUSTGATE_TEST_SWARM_HOST").ok()?;
    assert_eq!(
        std::env::var("RUSTGATE_TEST_SWARM_CONFIRM").as_deref(),
        Ok("disposable"),
        "set RUSTGATE_TEST_SWARM_CONFIRM=disposable to confirm this is a throwaway lab cluster"
    );
    assert!(
        !matches!(host.as_str(), "unix:///var/run/docker.sock" | "unix:///run/docker.sock"),
        "refusing the default local Docker socket; point at a lab manager explicitly"
    );
    Some(host)
}

async fn wait_running(swarm: &DockerSwarm, service: &str, want: usize) -> bool {
    for _ in 0..90 {
        let inv = swarm.inventory().await.unwrap();
        let running = inv.tasks.iter().filter(|t| t.service_external_id == service && t.state == "running").count();
        if running == want {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    false
}

#[tokio::test]
#[ignore = "live: needs a disposable lab Swarm, run via `make test-swarm`"]
async fn live_swarm_inventory_scale_and_drain() {
    let Some(host) = guarded_endpoint() else {
        panic!("RUSTGATE_TEST_SWARM_HOST is not set");
    };
    let swarm = DockerSwarm::connect(&host).unwrap();
    let inv = swarm.inventory().await.expect("inventory from the lab manager");
    assert!(!inv.simulated, "the live adapter must never label data simulated");
    assert!(
        inv.nodes.iter().any(|n| n.role == "manager" && n.labels.get("rustgate.test").map(String::as_str) == Some("disposable")),
        "no manager carries rustgate.test=disposable: refusing to touch this cluster"
    );
    assert!(inv.nodes.iter().any(|n| n.leader), "SW-01: leader must be visible");
    println!("LIVE inventory: {} nodes, {} services, {} tasks", inv.nodes.len(), inv.services.len(), inv.tasks.len());

    // SW-03: scale the designated test service by one and restore it.
    let svc = inv
        .services
        .iter()
        .find(|s| s.labels.get("rustgate.test").map(String::as_str) == Some("true") && s.mode == "replicated")
        .expect("create a replicated service labelled rustgate.test=true in the lab first");
    let original = svc.replicas.unwrap_or(1);
    // A stale expected version is refused before any change.
    assert!(swarm.scale(&svc.external_id, svc.version - 1, original + 1).await.is_err());
    swarm.scale(&svc.external_id, svc.version, original + 1).await.unwrap();
    assert!(wait_running(&swarm, &svc.external_id, (original + 1) as usize).await, "scale-up did not converge");
    let v = swarm.inventory().await.unwrap().services.into_iter().find(|s| s.external_id == svc.external_id).unwrap().version;
    swarm.scale(&svc.external_id, v, original).await.unwrap();
    assert!(wait_running(&swarm, &svc.external_id, original as usize).await, "scale-down did not converge");

    // SW-04: drain and reactivate a designated worker, if the lab provides one.
    if let Some(node) =
        inv.nodes.iter().find(|n| n.role == "worker" && n.labels.get("rustgate.test.drainable").map(String::as_str) == Some("true"))
    {
        swarm.set_availability(&node.external_id, node.version, "drain").await.unwrap();
        let now = swarm.inventory().await.unwrap().nodes.into_iter().find(|n| n.external_id == node.external_id).unwrap();
        assert_eq!(now.availability, "drain");
        swarm.set_availability(&node.external_id, now.version, "active").await.unwrap();
    } else {
        println!("LIVE drain skipped: no worker labelled rustgate.test.drainable=true");
    }
}
