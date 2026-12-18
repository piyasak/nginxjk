//! Agent loop: push inventory, poll and execute commands with version checks.

use std::sync::Arc;
use std::time::Duration;

use rustgate_contracts::agent::{AgentCommand, CommandEnvelope, CommandResult, SyncResponse};

use crate::swarm::SwarmApi;

pub struct Agent {
    pub controller: String,
    pub http: reqwest::Client,
    pub swarm: Arc<dyn SwarmApi>,
}

impl Agent {
    fn url(&self, p: &str) -> String {
        format!("{}{}", self.controller.trim_end_matches('/'), p)
    }

    pub async fn push_inventory(&self) -> anyhow::Result<SyncResponse> {
        let inv = self.swarm.inventory().await?;
        let r = self.http.post(self.url("/agent/v1/inventory")).json(&inv).send().await?;
        if !r.status().is_success() {
            anyhow::bail!("inventory refused: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    pub async fn execute(&self, cmd: &AgentCommand) -> CommandResult {
        let res = match cmd {
            AgentCommand::Scale { service_id, expected_version, replicas } => self.swarm.scale(service_id, *expected_version, *replicas).await,
            AgentCommand::SetAvailability { node_id, expected_version, availability } => {
                self.swarm.set_availability(node_id, *expected_version, availability).await
            }
            AgentCommand::UpdateImage { service_id, expected_version, image } => self.swarm.update_image(service_id, *expected_version, image).await,
            AgentCommand::RollbackService { service_id, expected_version } => self.swarm.rollback_service(service_id, *expected_version).await,
        };
        match res {
            Ok(()) => CommandResult {
                status: "succeeded".into(),
                message: "applied".into(),
            },
            Err(e) if e.downcast_ref::<crate::swarm::StaleVersion>().is_some() => CommandResult {
                status: "rejected".into(),
                message: e.to_string(),
            },
            Err(e) => CommandResult {
                status: "failed".into(),
                message: e.to_string(),
            },
        }
    }

    /// Poll once; returns the number of commands processed.
    pub async fn poll_commands(&self) -> anyhow::Result<usize> {
        let r = self.http.get(self.url("/agent/v1/commands")).send().await?;
        if !r.status().is_success() {
            anyhow::bail!("command poll refused: {}", r.status());
        }
        let cmds: Vec<CommandEnvelope> = r.json().await?;
        for c in &cmds {
            tracing::info!(command_id = %c.command_id, command = ?c.command, "executing command");
            let result = self.execute(&c.command).await;
            self.http
                .post(self.url(&format!("/agent/v1/commands/{}/result", c.command_id)))
                .json(&result)
                .send()
                .await?
                .error_for_status()?;
        }
        if !cmds.is_empty() {
            // Report the new state promptly so convergence is observed.
            let _ = self.push_inventory().await;
        }
        Ok(cmds.len())
    }

    pub async fn run(self, inventory_every: Duration, poll_every: Duration) {
        let mut last_inv = tokio::time::Instant::now() - inventory_every;
        loop {
            if last_inv.elapsed() >= inventory_every {
                match self.push_inventory().await {
                    Ok(_) => last_inv = tokio::time::Instant::now(),
                    Err(e) => tracing::warn!(error = %e, "inventory push failed"),
                }
            }
            if let Err(e) = self.poll_commands().await {
                tracing::warn!(error = %e, "command poll failed");
            }
            tokio::time::sleep(poll_every).await;
        }
    }
}
