//! Normalized security/telemetry event envelope (SOC-01).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

pub const MAX_BATCH: usize = 1000;
pub const MAX_ATTRIBUTES_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct EventEnvelope {
    pub source_id: String,
    pub event_id: String,
    pub observed_at: DateTime<Utc>,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub route_id: Option<Uuid>,
    #[serde(default)]
    pub request_id: Option<String>,
    /// e.g. `runtime.unexpected_shell`, `auth.login_failed`, `proxy.summary`.
    pub kind: String,
    /// `falco`, `proxy`, `audit`, `swarm`, `docker`, `collector`, `controller`.
    pub source: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub simulated: bool,
    #[serde(default)]
    pub attributes: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EventBatch {
    pub events: Vec<EventEnvelope>,
    /// Collector heartbeat information.
    #[serde(default)]
    pub dropped_since_last: u64,
    #[serde(default)]
    pub spool_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, Default)]
pub struct IngestResult {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: Vec<RejectedEvent>,
    pub alerts_touched: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RejectedEvent {
    pub index: usize,
    pub reason: String,
}

pub const KNOWN_SOURCES: &[&str] = &["falco", "proxy", "audit", "swarm", "docker", "collector", "controller"];
pub const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

/// Structural validation of an envelope. Returns a reason when invalid.
pub fn validate_envelope(e: &EventEnvelope) -> Result<(), String> {
    let bad_id = |s: &str| s.is_empty() || s.len() > 200 || s.chars().any(|c| c.is_control());
    if bad_id(&e.source_id) {
        return Err("source_id must be 1-200 printable characters".into());
    }
    if bad_id(&e.event_id) {
        return Err("event_id must be 1-200 printable characters".into());
    }
    if e.kind.is_empty() || e.kind.len() > 100 || !e.kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_') {
        return Err("kind must be dotted lowercase identifier".into());
    }
    if !KNOWN_SOURCES.contains(&e.source.as_str()) {
        return Err(format!("unknown source '{}'", e.source));
    }
    if let Some(s) = &e.severity {
        if !SEVERITIES.contains(&s.as_str()) {
            return Err(format!("unknown severity '{s}'"));
        }
    }
    if serde_json::to_string(&e.attributes).map(|s| s.len()).unwrap_or(usize::MAX) > MAX_ATTRIBUTES_BYTES {
        return Err("attributes exceed 16 KiB".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> EventEnvelope {
        EventEnvelope {
            source_id: "c1".into(),
            event_id: "e1".into(),
            observed_at: Utc::now(),
            cluster_id: None,
            service_id: None,
            node: None,
            route_id: None,
            request_id: None,
            kind: "runtime.unexpected_shell".into(),
            source: "falco".into(),
            severity: Some("high".into()),
            simulated: false,
            attributes: Value::Null,
        }
    }

    #[test]
    fn soc01_rejects_invalid_envelopes() {
        assert!(validate_envelope(&ev()).is_ok());
        let mut e = ev();
        e.source = "evil".into();
        assert!(validate_envelope(&e).is_err());
        let mut e = ev();
        e.event_id = "".into();
        assert!(validate_envelope(&e).is_err());
        let mut e = ev();
        e.kind = "Bad Kind!".into();
        assert!(validate_envelope(&e).is_err());
        let mut e = ev();
        e.severity = Some("apocalyptic".into());
        assert!(validate_envelope(&e).is_err());
        let mut e = ev();
        e.attributes = Value::String("x".repeat(20_000));
        assert!(validate_envelope(&e).is_err());
    }
}
