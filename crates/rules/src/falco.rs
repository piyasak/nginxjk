//! Normalize Falco JSON output into RustGate event envelopes. Falco output is untrusted:
//! fields are length-limited and redacted before they leave the collector.

use chrono::{DateTime, Utc};
use rustgate_contracts::events::EventEnvelope;
use rustgate_domain::digest::sha256_hex;
use rustgate_domain::redact::redact_json;
use serde_json::{json, Value};
use uuid::Uuid;

const SHELL_MARKERS: &[&str] = &["shell", "terminal"];

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn priority_to_severity(p: &str) -> &'static str {
    match p.to_ascii_lowercase().as_str() {
        "emergency" | "alert" | "critical" => "critical",
        "error" => "high",
        "warning" => "medium",
        "notice" => "low",
        _ => "info",
    }
}

/// Convert one Falco JSON alert. `service_map` resolves a Swarm service name label to a
/// RustGate service UUID when known.
pub fn normalize(
    raw: &Value,
    source_id: &str,
    cluster_id: Option<Uuid>,
    node: Option<&str>,
    service_lookup: &dyn Fn(&str) -> Option<Uuid>,
) -> Result<EventEnvelope, String> {
    let rule = raw.get("rule").and_then(Value::as_str).ok_or("missing rule")?;
    let time = raw.get("time").and_then(Value::as_str).ok_or("missing time")?;
    let observed_at: DateTime<Utc> = time.parse().map_err(|_| "invalid time")?;
    let priority = raw.get("priority").and_then(Value::as_str).unwrap_or("informational");
    let fields = raw.get("output_fields").cloned().unwrap_or(Value::Null);
    let f = |k: &str| fields.get(k).and_then(Value::as_str).map(|s| clip(s, 256));
    let container_id = f("container.id").filter(|c| c != "host");
    let container_name = f("container.name");
    let swarm_service = f("container.label.com.docker.swarm.service.name");
    let rule_l = rule.to_ascii_lowercase();
    let is_shell = SHELL_MARKERS.iter().any(|m| rule_l.contains(m));
    let kind = if is_shell { "runtime.unexpected_shell" } else { "runtime.falco" };
    // Stable event id: Falco has no id field, so hash the raw line.
    let event_id = raw
        .get("uuid")
        .and_then(Value::as_str)
        .map(|s| clip(s, 128))
        .unwrap_or_else(|| sha256_hex(serde_json::to_string(raw).unwrap_or_default().as_bytes())[..32].to_string());
    let attributes = redact_json(&json!({
        "rule": clip(rule, 200),
        "priority": priority,
        "output": raw.get("output").and_then(Value::as_str).map(|s| clip(s, 1024)),
        "container_id": container_id,
        "container_name": container_name,
        "swarm_service": swarm_service,
        "proc_name": f("proc.name"),
        "proc_cmdline": f("proc.cmdline"),
        "user": f("user.name"),
    }));
    Ok(EventEnvelope {
        source_id: source_id.to_string(),
        event_id,
        observed_at,
        cluster_id,
        service_id: swarm_service.as_deref().and_then(service_lookup),
        node: node.map(str::to_string).or_else(|| raw.get("hostname").and_then(Value::as_str).map(|s| clip(s, 128))),
        route_id: None,
        request_id: None,
        kind: kind.to_string(),
        source: "falco".into(),
        severity: Some(priority_to_severity(priority).to_string()),
        simulated: false,
        attributes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_shell_alert_and_redacts() {
        let raw = json!({
            "time": "2026-12-18T02:00:00.123456789Z",
            "rule": "Terminal shell in container",
            "priority": "Notice",
            "output": "A shell was spawned token=abc123",
            "hostname": "worker-1",
            "output_fields": {
                "container.id": "abc123def456",
                "container.name": "grafana.1.xyz",
                "container.label.com.docker.swarm.service.name": "grafana",
                "proc.cmdline": "sh -c PASSWORD=hunter2"
            }
        });
        let svc = Uuid::from_u128(5);
        let e = normalize(&raw, "falco-worker-1", None, None, &|n| (n == "grafana").then_some(svc)).unwrap();
        assert_eq!(e.kind, "runtime.unexpected_shell");
        assert_eq!(e.service_id, Some(svc));
        assert_eq!(e.node.as_deref(), Some("worker-1"));
        let s = e.attributes.to_string();
        assert!(!s.contains("hunter2") && !s.contains("abc123 "), "{s}");
        // deterministic id: same line twice => same event id (deduplicated downstream)
        let e2 = normalize(&raw, "falco-worker-1", None, None, &|_| None).unwrap();
        assert_eq!(e.event_id, e2.event_id);
    }

    #[test]
    fn rejects_malformed() {
        assert!(normalize(&json!({"rule": "x"}), "s", None, None, &|_| None).is_err());
        assert!(normalize(&json!({"rule": "x", "time": "nope"}), "s", None, None, &|_| None).is_err());
    }
}
