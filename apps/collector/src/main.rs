//! rustgate-collector: forwards Falco JSON output to the controller.
//!
//! Configure Falco with `json_output: true` and `file_output` (or pipe stdout) and point
//! `--input` at that file, or `-` for stdin. Log text is untrusted and redacted.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use rustgate_agent::client::{enroll, mtls_client, Identity};
use rustgate_collector::spool::{Spool, DEFAULT_MAX_BYTES};
use rustgate_collector::{retry_delay, Collector};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};

#[derive(Parser)]
#[command(name = "rustgate-collector")]
struct Cli {
    #[arg(long, env = "RUSTGATE_CONTROLLER", global = true, default_value = "")]
    controller: String,
    #[arg(long, env = "RUSTGATE_COLLECTOR_STATE", global = true, default_value = "/var/lib/rustgate-collector")]
    state_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Enroll {
        #[arg(long, env = "RUSTGATE_ENROLL_TOKEN_FILE")]
        token_file: PathBuf,
        #[arg(long, env = "RUSTGATE_CONTROLLER_CA_FILE")]
        ca_file: PathBuf,
        #[arg(long, env = "RUSTGATE_COLLECTOR_NAME")]
        name: String,
    },
    Run {
        /// Falco JSON lines: a file to follow, or `-` for stdin.
        #[arg(long, env = "RUSTGATE_FALCO_INPUT", default_value = "-")]
        input: String,
        #[arg(long, env = "RUSTGATE_NODE_NAME")]
        node: Option<String>,
        #[arg(long, env = "RUSTGATE_SPOOL_MAX_BYTES", default_value_t = DEFAULT_MAX_BYTES)]
        spool_max_bytes: u64,
        #[arg(long, default_value_t = 15)]
        heartbeat_secs: u64,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    rustgate_pqtls::install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    let cli = Cli::parse();
    anyhow::ensure!(!cli.controller.is_empty(), "--controller is required");
    match cli.cmd {
        Cmd::Enroll { token_file, ca_file, name } => {
            let id = enroll(
                &cli.controller,
                &std::fs::read_to_string(ca_file)?,
                &std::fs::read_to_string(token_file)?,
                "collector",
                &name,
                &cli.state_dir,
            )
            .await?;
            tracing::info!(identity = %id.identity_id, "collector enrolled");
        }
        Cmd::Run { input, node, spool_max_bytes, heartbeat_secs } => {
            let id = Identity::load(&cli.state_dir)?.ok_or_else(|| anyhow::anyhow!("not enrolled"))?;
            let collector = Collector {
                controller: cli.controller.clone(),
                http: mtls_client(&id)?,
                source_id: format!("collector:{}", id.identity_id),
                node,
            };
            let mut spool = Spool::open(&cli.state_dir.join("spool"), spool_max_bytes)?;
            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(10_000);
            tokio::spawn(read_input(input, tx));
            let mut hb = tokio::time::interval(Duration::from_secs(heartbeat_secs));
            let mut flush = tokio::time::interval(Duration::from_secs(1));
            let mut attempt = 0u32;
            let mut invalid = 0u64;
            loop {
                tokio::select! {
                    Some(line) = rx.recv() => {
                        match collector.normalize_line(&line) {
                            Some(e) => spool.append(&[e])?,
                            None => { invalid += 1; if invalid % 100 == 1 { tracing::warn!(invalid, "skipping non-Falco input line"); } }
                        }
                    }
                    _ = flush.tick() => {
                        match collector.flush(&mut spool).await {
                            Ok(_) => attempt = 0,
                            Err(e) => {
                                tracing::warn!(error = %e, spool_bytes = spool.bytes(), "forwarding failed; events stay spooled");
                                tokio::time::sleep(retry_delay(attempt)).await;
                                attempt += 1;
                            }
                        }
                    }
                    _ = hb.tick() => {
                        if let Err(e) = collector.heartbeat(&mut spool).await {
                            tracing::warn!(error = %e, "heartbeat failed");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn read_input(input: String, tx: tokio::sync::mpsc::Sender<String>) {
    if input == "-" {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            if tx.send(l).await.is_err() {
                return;
            }
        }
        return;
    }
    // Follow a file (tail -F semantics, starting at the end).
    loop {
        let Ok(mut f) = tokio::fs::File::open(&input).await else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };
        let _ = f.seek(std::io::SeekFrom::End(0)).await;
        let mut reader = BufReader::new(f);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => tokio::time::sleep(Duration::from_millis(200)).await,
                Ok(_) => {
                    if line.len() <= 64 * 1024 && tx.send(line.clone()).await.is_err() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
    }
}
