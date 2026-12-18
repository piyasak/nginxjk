//! SOC rule catalog and pure evaluation logic (SOC-03).
//!
//! Evaluation is split in two phases so it stays deterministic and testable:
//! [`evaluate`] maps one event to [`Check`]s; single-event checks are detections, while
//! windowed checks describe the aggregate the controller must compute with SQL before
//! calling [`count_breached`] or [`web_breached`].

pub mod falco;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub const LATE_ALLOWANCE_SECS: i64 = 60;
pub const GROUP_WINDOW_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleConfig {
    pub auth_failures: i64,
    pub auth_window_secs: i64,
    pub web_min_requests: i64,
    pub web_min_share: f64,
    pub web_window_secs: i64,
    pub heartbeat_missing_secs: i64,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            auth_failures: 10,
            auth_window_secs: 300,
            web_min_requests: 100,
            web_min_share: 0.05,
            web_window_secs: 300,
            heartbeat_missing_secs: 90,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleDef {
    pub id: &'static str,
    pub version: i32,
    pub title: &'static str,
    pub severity: &'static str,
    pub condition: String,
    pub action: &'static str,
}

pub fn catalog(cfg: &RuleConfig) -> Vec<RuleDef> {
    vec![
        RuleDef {
            id: "AUTH-01",
            version: 1,
            title: "Repeated failed management logins",
            severity: "high",
            condition: format!("{} failed management logins from one source in {} seconds", cfg.auth_failures, cfg.auth_window_secs),
            action: "Review account and source",
        },
        RuleDef {
            id: "CFG-01",
            version: 1,
            title: "Active route digest differs from acknowledged revision",
            severity: "high",
            condition: "Observed proxy digest differs from acknowledged revision outside a deployment".into(),
            action: "Compare snapshots",
        },
        RuleDef {
            id: "RUN-01",
            version: 1,
            title: "Unexpected shell in monitored container",
            severity: "high",
            condition: "Falco reports unexpected shell activity for a monitored container".into(),
            action: "Review task and deployment timeline",
        },
        RuleDef {
            id: "SWM-01",
            version: 1,
            title: "New Swarm manager without approved change",
            severity: "critical",
            condition: "New manager membership without approved external change reference".into(),
            action: "Verify identity with cluster owner",
        },
        RuleDef {
            id: "EXP-01",
            version: 1,
            title: "Internal service gained unapproved published port",
            severity: "critical",
            condition: "Service gains a published port outside its allowed baseline".into(),
            action: "Compare published ports with allowed baseline",
        },
        RuleDef {
            id: "TEL-01",
            version: 1,
            title: "Collector heartbeat missing",
            severity: "high",
            condition: format!("Collector heartbeat missing for {} seconds", cfg.heartbeat_missing_secs),
            action: "Flag coverage gap and notify owner",
        },
        RuleDef {
            id: "CERT-01",
            version: 1,
            title: "Certificate approaching expiry",
            severity: "medium",
            condition: "Active certificate expires within 30, 14 or 7 days".into(),
            action: "Upload and publish a rotated certificate",
        },
        RuleDef {
            id: "WEB-01",
            version: 1,
            title: "Elevated 5xx share on route",
            severity: "medium",
            condition: format!(
                "At least {} requests in {} seconds with 5xx share at least {}% for one route",
                cfg.web_min_requests,
                cfg.web_window_secs,
                cfg.web_min_share * 100.0
            ),
            action: "Correlate with releases and upstream health",
        },
    ]
}

/// Minimal facts about a stored event needed for evaluation.
#[derive(Debug, Clone)]
pub struct EventFacts<'a> {
    pub kind: &'a str,
    pub source: &'a str,
    pub observed_at: DateTime<Utc>,
    pub cluster_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub route_id: Option<Uuid>,
    pub node: Option<&'a str>,
    pub attributes: &'a Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Detection {
    pub rule_id: &'static str,
    pub rule_version: i32,
    pub severity: &'static str,
    pub title: String,
    pub entity: String,
    pub group_key: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Check {
    /// The event alone satisfies the rule.
    Single(Detection),
    /// Count events of `kind` whose `attributes[attr]` equals `value` with observed_at in
    /// `[at - window, at]`; detection when the count reaches `threshold`.
    Count {
        detection: Detection,
        kind: &'static str,
        attr: &'static str,
        value: String,
        window_secs: i64,
        threshold: i64,
    },
    /// Sum `requests` and `errors_5xx` of `proxy.summary` events for the route within
    /// the window, then call [`web_breached`].
    WebErrors {
        detection: Detection,
        route_id: Uuid,
        window_secs: i64,
    },
}

pub fn group_key(cluster: Option<Uuid>, rule: &str, entity: &str) -> String {
    format!(
        "{}|{rule}|{entity}",
        cluster.map(|c| c.to_string()).unwrap_or_else(|| "-".into())
    )
}

fn det(rule: &str, cluster: Option<Uuid>, entity: String, title: String, cfg: &RuleConfig) -> Detection {
    let def = catalog(cfg).into_iter().find(|d| d.id == rule).expect("rule in catalog");
    Detection {
        rule_id: def.id,
        rule_version: def.version,
        severity: def.severity,
        title,
        group_key: group_key(cluster, def.id, &entity),
        entity,
    }
}

fn attr<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn approved(v: &Value) -> bool {
    v.get("approved").and_then(Value::as_bool).unwrap_or(false)
}

/// Map one event to the checks it may trigger.
pub fn evaluate(e: &EventFacts, cfg: &RuleConfig) -> Vec<Check> {
    let mut out = Vec::new();
    match e.kind {
        "auth.login_failed" => {
            if let Some(src) = attr(e.attributes, "source_ip") {
                out.push(Check::Count {
                    detection: det("AUTH-01", e.cluster_id, format!("source:{src}"), format!("Failed logins from {src}"), cfg),
                    kind: "auth.login_failed",
                    attr: "source_ip",
                    value: src.to_string(),
                    window_secs: cfg.auth_window_secs,
                    threshold: cfg.auth_failures,
                });
            }
        }
        "config.drift" => {
            let gw = attr(e.attributes, "gateway_id").unwrap_or("unknown");
            out.push(Check::Single(det("CFG-01", e.cluster_id, format!("gateway:{gw}"), "Proxy digest drift".into(), cfg)));
        }
        "runtime.unexpected_shell" => {
            let monitored = e.service_id.is_some() || attr(e.attributes, "container_id").is_some();
            if monitored {
                let entity = match (e.service_id, attr(e.attributes, "container_id")) {
                    (Some(s), _) => format!("service:{s}"),
                    (None, Some(c)) => format!("container:{c}"),
                    _ => unreachable!(),
                };
                let what = attr(e.attributes, "container_name").unwrap_or("container");
                out.push(Check::Single(det("RUN-01", e.cluster_id, entity, format!("Shell activity in {what}"), cfg)));
            }
        }
        "swarm.manager_added" if !approved(e.attributes) => {
            let node = e.node.unwrap_or("unknown");
            out.push(Check::Single(det("SWM-01", e.cluster_id, format!("node:{node}"), format!("New manager {node}"), cfg)));
        }
        "swarm.port_published" if !approved(e.attributes) => {
            let svc = e.service_id.map(|s| s.to_string()).unwrap_or_else(|| "unknown".into());
            let port = e.attributes.get("published_port").map(|p| p.to_string()).unwrap_or_default();
            out.push(Check::Single(det(
                "EXP-01",
                e.cluster_id,
                format!("service:{svc}"),
                format!("Unapproved published port {port}"),
                cfg,
            )));
        }
        "telemetry.heartbeat_missing" => {
            let src = attr(e.attributes, "collector_source_id").unwrap_or("unknown");
            out.push(Check::Single(det("TEL-01", e.cluster_id, format!("collector:{src}"), format!("Collector {src} silent"), cfg)));
        }
        "certificate.expiring" => {
            let id = attr(e.attributes, "certificate_id").unwrap_or("unknown");
            let days = e.attributes.get("threshold_days").and_then(Value::as_i64).unwrap_or(30);
            out.push(Check::Single(det(
                "CERT-01",
                e.cluster_id,
                format!("certificate:{id}:{days}d"),
                format!("Certificate expires within {days} days"),
                cfg,
            )));
        }
        "proxy.summary" => {
            if let Some(route) = e.route_id {
                out.push(Check::WebErrors {
                    detection: det("WEB-01", e.cluster_id, format!("route:{route}"), "Elevated 5xx share".into(), cfg),
                    route_id: route,
                    window_secs: cfg.web_window_secs,
                });
            }
        }
        _ => {}
    }
    let _ = e.source;
    out
}

pub fn count_breached(count: i64, threshold: i64) -> bool {
    count >= threshold
}

pub fn web_breached(requests: i64, errors_5xx: i64, cfg: &RuleConfig) -> bool {
    requests >= cfg.web_min_requests && requests > 0 && (errors_5xx as f64 / requests as f64) >= cfg.web_min_share
}

/// An event is late when it arrives more than the allowance after it was observed.
pub fn is_late(observed_at: DateTime<Utc>, received_at: DateTime<Utc>) -> bool {
    received_at - observed_at > Duration::seconds(LATE_ALLOWANCE_SECS)
}

/// Whether an existing alert (first detected at `first_detected`) still accepts new
/// evidence for the same group key at `now`.
pub fn in_group_window(first_detected: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now - first_detected < Duration::seconds(GROUP_WINDOW_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn facts<'a>(kind: &'a str, attrs: &'a Value) -> EventFacts<'a> {
        EventFacts {
            kind,
            source: "falco",
            observed_at: Utc::now(),
            cluster_id: Some(Uuid::from_u128(4)),
            service_id: Some(Uuid::from_u128(5)),
            route_id: Some(Uuid::from_u128(6)),
            node: Some("node-1"),
            attributes: attrs,
        }
    }

    #[test]
    fn soc03_catalog_has_prd_rules_plus_cert_expiry() {
        let c = catalog(&RuleConfig::default());
        let ids: Vec<_> = c.iter().map(|r| r.id).collect();
        assert_eq!(ids, ["AUTH-01", "CFG-01", "RUN-01", "SWM-01", "EXP-01", "TEL-01", "CERT-01", "WEB-01"]);
        assert_eq!(c.iter().find(|r| r.id == "SWM-01").unwrap().severity, "critical");
        assert_eq!(c.iter().find(|r| r.id == "WEB-01").unwrap().severity, "medium");
    }

    #[test]
    fn run01_requires_monitored_container() {
        let a = json!({});
        let checks = evaluate(&facts("runtime.unexpected_shell", &a), &RuleConfig::default());
        assert!(matches!(&checks[0], Check::Single(d) if d.rule_id == "RUN-01"));
        let mut f = facts("runtime.unexpected_shell", &a);
        f.service_id = None;
        assert!(evaluate(&f, &RuleConfig::default()).is_empty());
    }

    #[test]
    fn group_key_is_cluster_rule_entity() {
        let a = json!({});
        let Check::Single(d) = &evaluate(&facts("runtime.unexpected_shell", &a), &RuleConfig::default())[0] else { panic!() };
        assert_eq!(d.group_key, format!("{}|RUN-01|service:{}", Uuid::from_u128(4), Uuid::from_u128(5)));
    }

    #[test]
    fn approved_changes_do_not_alert() {
        let ok = json!({"approved": true, "published_port": 8080});
        assert!(evaluate(&facts("swarm.port_published", &ok), &RuleConfig::default()).is_empty());
        let bad = json!({"published_port": 8080});
        assert_eq!(evaluate(&facts("swarm.port_published", &bad), &RuleConfig::default()).len(), 1);
        assert_eq!(evaluate(&facts("swarm.manager_added", &json!({})), &RuleConfig::default()).len(), 1);
    }

    #[test]
    fn auth01_and_web01_thresholds() {
        let cfg = RuleConfig::default();
        let a = json!({"source_ip": "203.0.113.5"});
        match &evaluate(&facts("auth.login_failed", &a), &cfg)[0] {
            Check::Count { threshold, window_secs, .. } => {
                assert_eq!(*threshold, 10);
                assert_eq!(*window_secs, 300);
            }
            other => panic!("{other:?}"),
        }
        assert!(!count_breached(9, 10));
        assert!(count_breached(10, 10));
        assert!(web_breached(100, 5, &cfg));
        assert!(!web_breached(99, 50, &cfg));
        assert!(!web_breached(200, 9, &cfg));
    }

    #[test]
    fn late_and_group_windows() {
        let now = Utc::now();
        assert!(!is_late(now - Duration::seconds(60), now));
        assert!(is_late(now - Duration::seconds(61), now));
        assert!(in_group_window(now - Duration::minutes(14), now));
        assert!(!in_group_window(now - Duration::minutes(15), now));
    }
}
