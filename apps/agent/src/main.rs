//! rustgate-agent: enrolls with the controller and reconciles one Swarm.
//!
//! It never discovers a Docker endpoint on its own: pass `--docker-host` explicitly, or
//! `--fixture demo` for the clearly simulated demo profile.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use rustgate_agent::client::{enroll, mtls_client, Identity};
use rustgate_agent::runner::Agent;
use rustgate_agent::swarm::{DockerSwarm, FixtureSwarm, SwarmApi};

#[derive(Parser)]
#[command(name = "rustgate-agent")]
struct Cli {
    /// Controller agent listener, e.g. https://controller.internal:8443
    #[arg(long, env = "RUSTGATE_CONTROLLER", global = true, default_value = "")]
    controller: String,
    /// Directory for the enrolled identity (key stays here, mode 0600).
    #[arg(long, env = "RUSTGATE_AGENT_STATE", global = true, default_value = "/var/lib/rustgate-agent")]
    state_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Enroll once with a single-use token and the controller CA shown with it.
    Enroll {
        #[arg(long, env = "RUSTGATE_ENROLL_TOKEN_FILE")]
        token_file: PathBuf,
        #[arg(long, env = "RUSTGATE_CONTROLLER_CA_FILE")]
        ca_file: PathBuf,
        #[arg(long, env = "RUSTGATE_AGENT_NAME")]
        name: String,
    },
    /// Run the reconcile loop.
    Run {
        /// Docker Engine endpoint (unix:///var/run/docker.sock or tcp://host:2375).
        #[arg(long, env = "RUSTGATE_DOCKER_HOST")]
        docker_host: Option<String>,
        /// Demo only: `demo` for the built-in fixture or a path to an inventory JSON.
        #[arg(long, env = "RUSTGATE_FIXTURE")]
        fixture: Option<String>,
        #[arg(long, default_value_t = 10)]
        inventory_secs: u64,
        #[arg(long, default_value_t = 2)]
        poll_secs: u64,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    let cli = Cli::parse();
    anyhow::ensure!(!cli.controller.is_empty(), "--controller is required");
    match cli.cmd {
        Cmd::Enroll { token_file, ca_file, name } => {
            let token = std::fs::read_to_string(token_file)?;
            let ca = std::fs::read_to_string(ca_file)?;
            let id = enroll(&cli.controller, &ca, &token, "agent", &name, &cli.state_dir).await?;
            tracing::info!(identity = %id.identity_id, cluster = %id.cluster_id, "enrolled");
        }
        Cmd::Run { docker_host, fixture, inventory_secs, poll_secs } => {
            let swarm: Arc<dyn SwarmApi> = match (docker_host, fixture) {
                (Some(h), None) => Arc::new(DockerSwarm::connect(&h)?),
                (None, Some(f)) if f == "demo" => {
                    tracing::warn!("SIMULATED: using the built-in demo Swarm fixture");
                    Arc::new(FixtureSwarm::demo())
                }
                (None, Some(path)) => {
                    tracing::warn!(%path, "SIMULATED: using a fixture inventory file");
                    Arc::new(FixtureSwarm::from_file(std::path::Path::new(&path))?)
                }
                _ => anyhow::bail!("pass exactly one of --docker-host or --fixture"),
            };
            let id = Identity::load(&cli.state_dir)?.ok_or_else(|| anyhow::anyhow!("not enrolled: run `rustgate-agent enroll` first"))?;
            let agent = Agent {
                controller: cli.controller,
                http: mtls_client(&id)?,
                swarm,
            };
            agent.run(Duration::from_secs(inventory_secs), Duration::from_secs(poll_secs)).await;
        }
    }
    Ok(())
}
