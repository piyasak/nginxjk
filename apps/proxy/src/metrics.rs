//! Lock-free per-route counters exported to the controller and Prometheus.

use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use rustgate_contracts::proxy::{RouteCounters, LATENCY_BUCKETS_MS};
use uuid::Uuid;

#[derive(Default)]
pub struct RouteMetric {
    requests: AtomicU64,
    s2: AtomicU64,
    s3: AtomicU64,
    s4: AtomicU64,
    s5: AtomicU64,
    buckets: [AtomicU64; LATENCY_BUCKETS_MS.len() + 1],
}

#[derive(Default)]
pub struct Metrics {
    routes: DashMap<Uuid, RouteMetric>,
    pub unmatched: AtomicU64,
}

impl Metrics {
    pub fn record(&self, route: Uuid, status: u16, latency_ms: f64) {
        let m = self.routes.entry(route).or_default();
        m.requests.fetch_add(1, Ordering::Relaxed);
        match status {
            200..=299 => &m.s2,
            300..=399 => &m.s3,
            400..=499 => &m.s4,
            _ => &m.s5,
        }
        .fetch_add(1, Ordering::Relaxed);
        let idx = LATENCY_BUCKETS_MS
            .iter()
            .position(|b| latency_ms <= *b)
            .unwrap_or(LATENCY_BUCKETS_MS.len());
        m.buckets[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Vec<RouteCounters> {
        self.routes
            .iter()
            .map(|e| {
                let m = e.value();
                RouteCounters {
                    route_id: *e.key(),
                    requests: m.requests.load(Ordering::Relaxed),
                    status_2xx: m.s2.load(Ordering::Relaxed),
                    status_3xx: m.s3.load(Ordering::Relaxed),
                    status_4xx: m.s4.load(Ordering::Relaxed),
                    status_5xx: m.s5.load(Ordering::Relaxed),
                    latency_buckets: m.buckets.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
                }
            })
            .collect()
    }

    pub fn prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# TYPE rustgate_requests_total counter\n");
        for r in self.snapshot() {
            for (class, v) in [("2xx", r.status_2xx), ("3xx", r.status_3xx), ("4xx", r.status_4xx), ("5xx", r.status_5xx)] {
                out.push_str(&format!(
                    "rustgate_requests_total{{route=\"{}\",class=\"{class}\"}} {v}\n",
                    r.route_id
                ));
            }
        }
        out.push_str("# TYPE rustgate_request_duration_ms histogram\n");
        for r in self.snapshot() {
            let mut cum = 0;
            for (i, c) in r.latency_buckets.iter().enumerate() {
                cum += c;
                let le = LATENCY_BUCKETS_MS
                    .get(i)
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "+Inf".into());
                out.push_str(&format!(
                    "rustgate_request_duration_ms_bucket{{route=\"{}\",le=\"{le}\"}} {cum}\n",
                    r.route_id
                ));
            }
            out.push_str(&format!(
                "rustgate_request_duration_ms_count{{route=\"{}\"}} {cum}\n",
                r.route_id
            ));
        }
        out.push_str(&format!(
            "# TYPE rustgate_unmatched_requests_total counter\nrustgate_unmatched_requests_total {}\n",
            self.unmatched.load(Ordering::Relaxed)
        ));
        out
    }
}
