//! Active health probes (PX-02): unhealthy after N consecutive failures, healthy again
//! after M consecutive successes. Probes resolve and check the destination at connection
//! time, pin the address and never follow redirects.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use rustgate_contracts::snapshot::{parse_target, GatewaySettings, PoolSpec};
use rustgate_domain::netpolicy::check_destination;

use crate::state::ProxyState;

pub async fn probe_once(pool: &PoolSpec, addr: &str, settings: &GatewaySettings, ca_pem: Option<&str>) -> Result<(), String> {
    let (host, port) = parse_target(addr).ok_or("invalid target")?;
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("resolve: {e}"))?
            .collect(),
    };
    let pinned = addrs
        .into_iter()
        .find(|a| check_destination(a.ip(), &settings.approved_networks, &settings.management_networks).is_ok())
        .ok_or("destination blocked by network policy")?;
    let url_host = pool.tls_server_name.clone().unwrap_or_else(|| host.clone());
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(pool.health.timeout_ms))
        .connect_timeout(Duration::from_millis(pool.health.timeout_ms));
    if url_host.parse::<IpAddr>().is_err() {
        b = b.resolve(&url_host, pinned);
    }
    if let Some(pem) = ca_pem {
        if let Ok(c) = reqwest::Certificate::from_pem(pem.as_bytes()) {
            b = b.add_root_certificate(c);
        }
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let scheme = if pool.tls { "https" } else { "http" };
    let display_host = if url_host.parse::<IpAddr>().is_ok() { pinned.ip().to_string() } else { url_host };
    let display_host = if display_host.contains(':') { format!("[{display_host}]") } else { display_host };
    let url = format!("{scheme}://{display_host}:{port}{}", pool.health.path);
    let resp = client.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            "probe timed out".to_string()
        } else if e.is_connect() {
            "connection failed".to_string()
        } else {
            "request failed".to_string()
        }
    })?;
    let s = resp.status().as_u16();
    if (200..400).contains(&s) {
        Ok(())
    } else {
        Err(format!("unhealthy status {s}"))
    }
}

pub async fn run(state: Arc<ProxyState>) {
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut prune = Instant::now();
    loop {
        tick.tick().await;
        if prune.elapsed() > Duration::from_secs(30) {
            state.prune_buckets();
            prune = Instant::now();
        }
        let Some(active) = state.active.load_full() else { continue };
        let settings = active.compiled.snapshot.settings.clone();
        for pool in &active.compiled.snapshot.pools {
            if !pool.health.enabled {
                continue;
            }
            for t in &pool.targets {
                let key = (pool.id, t.address.clone());
                let mut entry = state.health.entry(key.clone()).or_default();
                let due = !entry.in_flight
                    && entry
                        .last_probe_instant
                        .map(|i| i.elapsed() >= Duration::from_millis(pool.health.interval_ms))
                        .unwrap_or(true);
                if !due {
                    continue;
                }
                entry.in_flight = true;
                drop(entry);
                let st = state.clone();
                let pool = pool.clone();
                let settings = settings.clone();
                tokio::spawn(async move {
                    let ca = st.config.upstream_ca_pem.clone();
                    let res = probe_once(&pool, &key.1, &settings, ca.as_deref()).await;
                    if let Some(mut e) = st.health.get_mut(&key) {
                        e.in_flight = false;
                        e.last_probe = Some(Utc::now());
                        e.last_probe_instant = Some(Instant::now());
                        match res {
                            Ok(()) => {
                                e.fails = 0;
                                e.successes = e.successes.saturating_add(1);
                                e.last_error = None;
                                if !e.healthy && e.successes >= pool.health.healthy_threshold {
                                    e.healthy = true;
                                    tracing::info!(pool = %pool.id, target = %key.1, "target restored");
                                }
                            }
                            Err(err) => {
                                e.successes = 0;
                                e.fails = e.fails.saturating_add(1);
                                e.last_error = Some(err);
                                if e.healthy && e.fails >= pool.health.unhealthy_threshold {
                                    e.healthy = false;
                                    tracing::warn!(pool = %pool.id, target = %key.1, "target removed after failed probes");
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}
