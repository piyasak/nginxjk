//! Proxy runtime state: the active immutable snapshot, certificate store, health
//! registry and rate-limit buckets. The request path only reads this state; it never
//! calls the controller or a database.

use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwapOption;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::x509::X509;
use rustgate_contracts::proxy::{ActivationResult, CertificateMaterial, ProxyError, ProxyStatus, TargetHealth};
use rustgate_contracts::snapshot::{compile, CompiledSnapshot, SnapshotEnvelope};
use rustgate_domain::ratelimit::TokenBucket;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::metrics::Metrics;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub state_dir: PathBuf,
    pub admin_token: String,
    pub upstream_ca_pem: Option<String>,
}

pub struct LoadedCert {
    pub id: Uuid,
    pub version: i64,
    pub fingerprint: String,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
}

pub struct Active {
    pub compiled: CompiledSnapshot,
    pub digest: String,
    pub rr: HashMap<Uuid, AtomicUsize>,
    pub certs_by_host: HashMap<String, Arc<LoadedCert>>,
    pub wildcard_certs: Vec<(String, Arc<LoadedCert>)>,
}

impl Active {
    pub fn cert_for(&self, sni: &str) -> Option<Arc<LoadedCert>> {
        let sni = sni.to_ascii_lowercase();
        if let Some(c) = self.certs_by_host.get(&sni) {
            return Some(c.clone());
        }
        self.wildcard_certs.iter().find(|(san, _)| rustgate_domain::cert::san_covers(san, &sni)).map(|(_, c)| c.clone())
    }
}

#[derive(Debug, Clone)]
pub struct TargetState {
    pub healthy: bool,
    pub fails: u32,
    pub successes: u32,
    pub last_error: Option<String>,
    pub last_probe: Option<DateTime<Utc>>,
    pub last_probe_instant: Option<Instant>,
    pub in_flight: bool,
}

impl Default for TargetState {
    fn default() -> Self {
        Self { healthy: true, fails: 0, successes: 0, last_error: None, last_probe: None, last_probe_instant: None, in_flight: false }
    }
}

pub struct ProxyState {
    pub config: ProxyConfig,
    pub active: ArcSwapOption<Active>,
    pub certs: DashMap<(Uuid, i64), Arc<LoadedCert>>,
    pub health: DashMap<(Uuid, String), TargetState>,
    pub buckets: DashMap<(Uuid, IpAddr), TokenBucket>,
    pub metrics: Metrics,
    pub started_at: DateTime<Utc>,
    pub rejected: AtomicU64,
    /// ACME HTTP-01 answers staged by the controller: token -> (key authorization, expiry).
    pub acme: DashMap<String, (String, Instant)>,
    epoch: Instant,
    activate_lock: std::sync::Mutex<()>,
}

pub type ActivationError = ProxyError;

/// Upper bound on staged ACME HTTP-01 answers.
pub const ACME_MAX: usize = 1000;

fn err(code: &str, message: impl Into<String>) -> ActivationError {
    ProxyError { code: code.into(), message: message.into(), issues: vec![] }
}

impl ProxyState {
    pub fn new(config: ProxyConfig) -> Self {
        Self {
            config,
            active: ArcSwapOption::empty(),
            certs: DashMap::new(),
            health: DashMap::new(),
            buckets: DashMap::new(),
            metrics: Metrics::default(),
            started_at: Utc::now(),
            rejected: AtomicU64::new(0),
            acme: DashMap::new(),
            epoch: Instant::now(),
            activate_lock: std::sync::Mutex::new(()),
        }
    }

    /// Stage an ACME HTTP-01 answer. Tokens and answers are base64url (RFC 8555 §8.3);
    /// anything else, or more than `ACME_MAX` live entries, is refused.
    pub fn put_acme_challenge(&self, token: &str, key_authorization: &str, ttl: std::time::Duration) -> Result<(), ProxyError> {
        let b64 = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let valid_answer = key_authorization.split_once('.').is_some_and(|(t, thumb)| t == token && b64(thumb) && thumb.len() <= 128);
        if !b64(token) || token.len() > 128 || !valid_answer {
            return Err(err("invalid_challenge", "token and key authorization must be base64url and match"));
        }
        let now = Instant::now();
        self.acme.retain(|_, (_, exp)| *exp > now);
        if self.acme.len() >= ACME_MAX && !self.acme.contains_key(token) {
            return Err(err("too_many_challenges", "too many pending ACME challenges"));
        }
        self.acme.insert(token.to_string(), (key_authorization.to_string(), now + ttl.min(std::time::Duration::from_secs(3600))));
        Ok(())
    }

    pub fn acme_answer(&self, token: &str) -> Option<String> {
        let e = self.acme.get(token)?;
        (e.1 > Instant::now()).then(|| e.0.clone())
    }

    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn snapshot_path(&self) -> PathBuf {
        self.config.state_dir.join("snapshot.json")
    }

    fn certs_dir(&self) -> PathBuf {
        self.config.state_dir.join("certs")
    }

    /// Install certificate material (from the controller or disk).
    pub fn install_cert(&self, m: &CertificateMaterial, persist: bool) -> Result<String, ActivationError> {
        let chain = X509::stack_from_pem(m.cert_pem.as_bytes()).map_err(|_| err("invalid_certificate", "certificate PEM is invalid"))?;
        let leaf = chain.first().ok_or_else(|| err("invalid_certificate", "no certificate in PEM"))?;
        let key = PKey::private_key_from_pem(m.key_pem.as_bytes()).map_err(|_| err("invalid_key", "private key PEM is invalid"))?;
        let pubkey = leaf.public_key().map_err(|_| err("invalid_certificate", "certificate public key unreadable"))?;
        if !pubkey.public_eq(&key) {
            return Err(err("key_mismatch", "private key does not match certificate"));
        }
        let der = leaf.to_der().map_err(|_| err("invalid_certificate", "certificate DER encoding failed"))?;
        let fingerprint = hex::encode(Sha256::digest(&der));
        if persist {
            let dir = self.certs_dir();
            std::fs::create_dir_all(&dir).map_err(|e| err("io", e.to_string()))?;
            let path = dir.join(format!("{}-{}.json", m.id, m.version));
            let body = serde_json::to_vec(m).expect("serializable");
            write_atomic(&path, &body, true).map_err(|e| err("io", e.to_string()))?;
        }
        self.certs
            .insert((m.id, m.version), Arc::new(LoadedCert { id: m.id, version: m.version, fingerprint: fingerprint.clone(), chain, key }));
        Ok(fingerprint)
    }

    /// Verify, persist and activate a snapshot. On any failure the active snapshot is
    /// left untouched (PX-06).
    pub fn activate(&self, env: &SnapshotEnvelope, persist: bool) -> Result<ActivationResult, ActivationError> {
        let _guard = self.activate_lock.lock().expect("activation lock");
        let result = self.activate_inner(env, persist);
        if result.is_err() {
            self.rejected.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn activate_inner(&self, env: &SnapshotEnvelope, persist: bool) -> Result<ActivationResult, ActivationError> {
        let digest = env.snapshot.digest();
        if digest != env.digest {
            return Err(err("digest_mismatch", "snapshot digest does not match its content"));
        }
        let compiled = compile(&env.snapshot).map_err(|issues| ProxyError {
            code: "invalid_snapshot".into(),
            message: "snapshot failed validation".into(),
            issues,
        })?;
        let mut certs_by_id: HashMap<Uuid, Arc<LoadedCert>> = HashMap::new();
        for c in &env.snapshot.certificates {
            let loaded = self
                .certs
                .get(&(c.id, c.version))
                .map(|e| e.value().clone())
                .ok_or_else(|| err("certificate_unavailable", format!("certificate {} v{} is not staged", c.id, c.version)))?;
            if loaded.fingerprint != c.fingerprint_sha256 {
                return Err(err("certificate_mismatch", format!("certificate {} fingerprint differs", c.id)));
            }
            certs_by_id.insert(c.id, loaded);
        }
        if persist {
            let body = serde_json::to_vec_pretty(env).expect("serializable");
            std::fs::create_dir_all(&self.config.state_dir).map_err(|e| err("io", e.to_string()))?;
            write_atomic(&self.snapshot_path(), &body, false).map_err(|e| err("persist_failed", e.to_string()))?;
        }
        let mut certs_by_host = HashMap::new();
        let mut wildcard_certs = Vec::new();
        for r in &env.snapshot.routes {
            if let Some(cid) = r.certificate_id {
                if let Some(c) = certs_by_id.get(&cid) {
                    certs_by_host.insert(r.host.clone(), c.clone());
                }
            }
        }
        for c in &env.snapshot.certificates {
            for san in &c.sans {
                if san.starts_with("*.") {
                    if let Some(l) = certs_by_id.get(&c.id) {
                        wildcard_certs.push((san.clone(), l.clone()));
                    }
                }
            }
        }
        let rr = env.snapshot.pools.iter().map(|p| (p.id, AtomicUsize::new(0))).collect();
        // drop health state for targets that no longer exist
        let live: std::collections::HashSet<(Uuid, String)> =
            env.snapshot.pools.iter().flat_map(|p| p.targets.iter().map(move |t| (p.id, t.address.clone()))).collect();
        self.health.retain(|k, _| live.contains(k));
        let revision = env.snapshot.revision;
        self.active.store(Some(Arc::new(Active { compiled, digest: digest.clone(), rr, certs_by_host, wildcard_certs })));
        tracing::info!(revision, %digest, "activated snapshot");
        Ok(ActivationResult { revision, digest })
    }

    /// Load persisted certificates and the last verified snapshot. An invalid snapshot is
    /// refused and the proxy reports not ready.
    pub fn load_from_disk(&self) {
        if let Ok(rd) = std::fs::read_dir(self.certs_dir()) {
            for entry in rd.flatten() {
                match std::fs::read(entry.path()).ok().and_then(|b| serde_json::from_slice::<CertificateMaterial>(&b).ok()) {
                    Some(m) => {
                        if let Err(e) = self.install_cert(&m, false) {
                            tracing::error!(path = %entry.path().display(), code = %e.code, "refusing stored certificate");
                        }
                    }
                    None => tracing::error!(path = %entry.path().display(), "unreadable stored certificate"),
                }
            }
        }
        let path = self.snapshot_path();
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<SnapshotEnvelope>(&bytes) {
                Ok(env) => match self.activate(&env, false) {
                    Ok(r) => tracing::info!(revision = r.revision, "loaded verified local snapshot"),
                    Err(e) => tracing::error!(code = %e.code, message = %e.message, "refusing invalid local snapshot; not ready"),
                },
                Err(e) => tracing::error!(error = %e, "local snapshot is corrupt; not ready"),
            },
            Err(_) => tracing::warn!("no local snapshot; readiness false until the controller publishes"),
        }
    }

    pub fn status(&self) -> ProxyStatus {
        let active = self.active.load_full();
        let mut targets = Vec::new();
        if let Some(a) = &active {
            for p in &a.compiled.snapshot.pools {
                for t in &p.targets {
                    let st = self.health.get(&(p.id, t.address.clone())).map(|e| e.value().clone()).unwrap_or_default();
                    targets.push(TargetHealth {
                        pool_id: p.id,
                        address: t.address.clone(),
                        healthy: st.healthy,
                        consecutive_failures: st.fails,
                        consecutive_successes: st.successes,
                        last_error: st.last_error,
                        last_probe_at: st.last_probe,
                    });
                }
            }
        }
        ProxyStatus {
            ready: active.is_some(),
            active_revision: active.as_ref().map(|a| a.compiled.snapshot.revision),
            active_digest: active.as_ref().map(|a| a.digest.clone()),
            started_at: self.started_at,
            now: Utc::now(),
            routes: self.metrics.snapshot(),
            targets,
            rejected_snapshots: self.rejected.load(Ordering::Relaxed),
        }
    }

    pub fn is_healthy(&self, pool: Uuid, addr: &str) -> bool {
        self.health.get(&(pool, addr.to_string())).map(|s| s.healthy).unwrap_or(true)
    }

    /// Rate-limit check for a client on a policy. Returns false on overflow.
    pub fn take_token(&self, policy: Uuid, client: IpAddr, rate: u32, burst: u32) -> bool {
        let now = self.now_ms();
        let mut entry = self.buckets.entry((policy, client)).or_insert_with(|| TokenBucket::new(rate, burst, now));
        entry.try_acquire(now)
    }

    /// Bound memory: drop buckets that have refilled completely.
    pub fn prune_buckets(&self) {
        let now = self.now_ms();
        self.buckets.retain(|_, b| !b.is_full(now));
    }
}

/// Write a file atomically: temp file, fsync, rename, fsync directory.
pub fn write_atomic(path: &Path, bytes: &[u8], secret: bool) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".{}.tmp", path.file_name().and_then(|s| s.to_str()).unwrap_or("x")));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if secret { 0o600 } else { 0o640 });
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn state() -> ProxyState {
        ProxyState::new(ProxyConfig { state_dir: std::env::temp_dir(), admin_token: "t".into(), upstream_ca_pem: None })
    }

    #[test]
    fn ws02_acme_answers_are_validated_and_expire() {
        let st = state();
        st.put_acme_challenge("tok_1-A", "tok_1-A.thumb_print", Duration::from_secs(60)).unwrap();
        assert_eq!(st.acme_answer("tok_1-A").as_deref(), Some("tok_1-A.thumb_print"));
        assert_eq!(st.acme_answer("other"), None);
        // the answer must belong to the token and be base64url
        assert!(st.put_acme_challenge("tok", "other.thumb", Duration::from_secs(60)).is_err());
        assert!(st.put_acme_challenge("../x", "../x.thumb", Duration::from_secs(60)).is_err());
        assert!(st.put_acme_challenge("tok", "tok.<script>", Duration::from_secs(60)).is_err());
        st.put_acme_challenge("gone", "gone.t", Duration::ZERO).unwrap();
        assert_eq!(st.acme_answer("gone"), None, "expired answers are not served");
    }

    #[test]
    fn ws02_acme_answers_are_bounded() {
        let st = state();
        for i in 0..ACME_MAX {
            st.put_acme_challenge(&format!("t{i}"), &format!("t{i}.x"), Duration::from_secs(60)).unwrap();
        }
        assert!(st.put_acme_challenge("one-more", "one-more.x", Duration::from_secs(60)).is_err());
        st.put_acme_challenge("t0", "t0.y", Duration::from_secs(60)).expect("replacing an existing token is allowed");
    }
}
