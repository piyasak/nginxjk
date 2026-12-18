//! Proxy admin API contract (controller -> proxy over the private admin network).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Certificate material delivered to the proxy. Sent only over the admin channel and
/// stored by the proxy with restrictive permissions; never returned by any API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateMaterial {
    pub id: Uuid,
    pub version: i64,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct LatencySummary {
    pub count: u64,
    pub p95_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct RouteCounters {
    pub route_id: Uuid,
    pub requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    /// Cumulative latency histogram bucket counts, upper bounds in `LATENCY_BUCKETS_MS`.
    pub latency_buckets: Vec<u64>,
}

pub const LATENCY_BUCKETS_MS: [f64; 14] = [
    1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0,
];

/// Estimate p95 from (non-cumulative) bucket counts. Returns None when empty.
pub fn p95_from_buckets(buckets: &[u64]) -> Option<f64> {
    let total: u64 = buckets.iter().sum();
    if total == 0 {
        return None;
    }
    let target = (total as f64 * 0.95).ceil() as u64;
    let mut seen = 0;
    for (i, c) in buckets.iter().enumerate() {
        seen += c;
        if seen >= target {
            return Some(*LATENCY_BUCKETS_MS.get(i).unwrap_or(&60000.0));
        }
    }
    Some(60000.0)
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct TargetHealth {
    pub pool_id: Uuid,
    pub address: String,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub last_error: Option<String>,
    pub last_probe_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ProxyStatus {
    pub ready: bool,
    pub active_revision: Option<i64>,
    pub active_digest: Option<String>,
    pub started_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
    pub routes: Vec<RouteCounters>,
    pub targets: Vec<TargetHealth>,
    pub rejected_snapshots: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ActivationResult {
    pub revision: i64,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProxyError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub issues: Vec<crate::snapshot::ValidationIssue>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p95_estimation() {
        assert_eq!(p95_from_buckets(&[0; 14]), None);
        let mut b = [0u64; 14];
        b[2] = 95; // <=5ms
        b[6] = 5; // <=100ms
        assert_eq!(p95_from_buckets(&b), Some(5.0));
        b[6] = 6;
        assert_eq!(p95_from_buckets(&b), Some(100.0));
    }
}
