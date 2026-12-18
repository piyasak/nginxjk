//! RustGate collector: reads Falco JSON lines, normalizes and redacts them, spools to a
//! bounded disk queue and forwards over mutual TLS with retries and heartbeats.

pub mod spool;

use std::time::Duration;

use rustgate_contracts::events::{EventBatch, IngestResult};
use serde_json::Value;

use crate::spool::Spool;

pub struct Collector {
    pub controller: String,
    pub http: reqwest::Client,
    pub source_id: String,
    pub node: Option<String>,
}

impl Collector {
    /// Normalize one raw Falco line. Invalid lines are skipped (and counted by the caller).
    pub fn normalize_line(&self, line: &str) -> Option<rustgate_contracts::events::EventEnvelope> {
        let raw: Value = serde_json::from_str(line.trim()).ok()?;
        rustgate_rules::falco::normalize(&raw, &self.source_id, None, self.node.as_deref(), &|_| None).ok()
    }

    fn url(&self, p: &str) -> String {
        format!("{}{}", self.controller.trim_end_matches('/'), p)
    }

    /// Forward spooled events. Returns how many were accepted or deduplicated.
    pub async fn flush(&self, spool: &mut Spool) -> anyhow::Result<usize> {
        let mut sent = 0;
        while let Some((seg, batch)) = spool.peek(500)? {
            if batch.is_empty() {
                spool.ack(&seg, usize::MAX)?;
                continue;
            }
            let n = batch.len();
            let body = EventBatch {
                events: batch,
                dropped_since_last: spool.dropped,
                spool_bytes: spool.bytes(),
            };
            let r = self.http.post(self.url("/agent/v1/events")).json(&body).send().await?;
            if !r.status().is_success() {
                anyhow::bail!("controller refused batch: {}", r.status());
            }
            let res: IngestResult = r.json().await?;
            if !res.rejected.is_empty() {
                tracing::warn!(rejected = res.rejected.len(), "controller rejected some events");
            }
            spool.dropped = 0;
            spool.ack(&seg, n)?;
            sent += n;
        }
        Ok(sent)
    }

    pub async fn heartbeat(&self, spool: &mut Spool) -> anyhow::Result<()> {
        let r = self
            .http
            .post(self.url("/agent/v1/heartbeat"))
            .json(&serde_json::json!({"dropped_since_last": spool.dropped, "spool_bytes": spool.bytes(), "node": self.node}))
            .send()
            .await?;
        if !r.status().is_success() {
            anyhow::bail!("heartbeat refused: {}", r.status());
        }
        spool.dropped = 0;
        Ok(())
    }
}

/// Exponential backoff with a cap, for transport retries.
pub fn retry_delay(attempt: u32) -> Duration {
    Duration::from_millis((500u64 << attempt.min(6)).min(30_000))
}
