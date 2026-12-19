//! Automatic HTTPS (WS-02): certificates from an ACME CA (Let's Encrypt) with HTTP-01.
//!
//! * Off unless `RUSTGATE_ACME_DIRECTORY` is set: nothing contacts a CA by default.
//! * An administrator accepts the CA's terms in the console; that creates the account.
//! * Each order stages its HTTP-01 answers on the proxy admin API, which serves them on
//!   `/.well-known/acme-challenge/` before routing, then removes them.
//! * The key is generated here, stored encrypted like an uploaded key and never returned.
//! * Issued certificates are stored as certificate versions; like an upload or rotation
//!   they take effect at the next go-live, so approvals on production still apply.
//! * Renewal runs 30 days before expiry and records an event asking for a go-live.
//!
//! CA error details are untrusted text: they are truncated, stripped of control
//! characters and only shown as data.

use std::time::Duration;

use instant_acme::{
    Account, AccountBuilder, AccountCredentials, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustgate_domain::cert::validate_upload;
use serde_json::json;
use uuid::Uuid;

use crate::api::certificates::{store_version, NewVersion};
use crate::audit::Audit;
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::services::compile::load_gateway;
use crate::services::soc;
use crate::state::AppState;

/// Renew this long before expiry.
pub const RENEW_BEFORE_DAYS: i64 = 30;
/// Wait this long after a failed renewal before trying again.
pub const RETRY_AFTER_HOURS: i64 = 6;
/// Names per certificate.
pub const MAX_HOSTS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    pub url: String,
    pub label: String,
    /// Test CA: certificates are not trusted by browsers.
    pub staging: bool,
}

pub const LE_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Resolve `RUSTGATE_ACME_DIRECTORY`. `None` when automatic HTTPS is off.
pub fn directory(cfg: &Config) -> anyhow::Result<Option<Directory>> {
    let Some(raw) = cfg.acme_directory.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    Ok(Some(match raw {
        "letsencrypt" => Directory { url: LE_PRODUCTION.into(), label: "Let's Encrypt".into(), staging: false },
        "letsencrypt-staging" => Directory { url: LE_STAGING.into(), label: "Let's Encrypt (staging)".into(), staging: true },
        url => {
            let u = reqwest::Url::parse(url).map_err(|e| anyhow::anyhow!("RUSTGATE_ACME_DIRECTORY {url:?}: {e}"))?;
            anyhow::ensure!(u.scheme() == "https", "RUSTGATE_ACME_DIRECTORY must be https://, letsencrypt or letsencrypt-staging");
            let host = u.host_str().unwrap_or_default().to_string();
            Directory { url: url.into(), label: host, staging: false }
        }
    }))
}

fn builder(cfg: &Config) -> anyhow::Result<AccountBuilder> {
    Ok(match &cfg.acme_ca_file {
        Some(p) => Account::builder_with_root(p)?,
        None => Account::builder()?,
    })
}

/// CA-provided text is untrusted: keep it short and printable.
pub fn sanitize(s: &str) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut out: String = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if out.len() > 400 {
        let cut = (0..=400).rev().find(|i| out.is_char_boundary(*i)).unwrap_or(0);
        out.truncate(cut);
        out.push('…');
    }
    out
}

/// Stable code for the console from an ACME problem type or transport failure.
pub fn error_code(detail: &str) -> &'static str {
    let d = detail.to_ascii_lowercase();
    if d.contains("ratelimited") || d.contains("rate limit") {
        "acme_rate_limited"
    } else if d.contains(":connection")
        || d.contains(":dns")
        || d.contains(":unauthorized")
        || d.contains("connection refused")
        || d.contains("timeout")
        || d.contains("no such host")
    {
        "acme_unreachable"
    } else if d.contains(":rejectedidentifier") || d.contains("policy forbids") {
        "acme_name_rejected"
    } else if d.contains("proxy admin") {
        "acme_gateway_unavailable"
    } else {
        "acme_failed"
    }
}

/// Register an account with the configured CA (external call, no transaction held).
pub async fn register(state: &AppState, contact_email: Option<&str>, by: Uuid) -> ApiResult<()> {
    let dir = directory(&state.cfg).map_err(|_| ApiError::internal())?.ok_or_else(disabled)?;
    let contact = contact_email.map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let b = builder(&state.cfg).map_err(|e| ApiError::unavailable(format!("ACME client: {e}")))?;
    let (_, creds) = b
        .create(&NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false }, dir.url.clone(), None)
        .await
        .map_err(|e| {
            ApiError::unavailable(format!("The certificate authority did not accept the account: {}", sanitize(&e.to_string())))
        })?;
    let secret = state.secrets.put("acme_account", &serde_json::to_vec(&creds).map_err(|_| ApiError::internal())?).await?;
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO acme_account (id, directory_url, contact_email, credentials_secret_id, tos_agreed_by, tos_agreed_at)
         VALUES (true, $1, $2, $3, $4, now())
         ON CONFLICT (id) DO UPDATE SET directory_url = $1, contact_email = $2, credentials_secret_id = $3,
           tos_agreed_by = $4, tos_agreed_at = now(), updated_at = now()",
    )
    .bind(&dir.url)
    .bind(contact_email)
    .bind(secret)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub fn disabled() -> ApiError {
    ApiError::conflict("acme_disabled", "Automatic HTTPS is not set up on this controller (RUSTGATE_ACME_DIRECTORY)")
}

/// Account for the configured directory, if the terms were accepted for it.
pub async fn account_row(state: &AppState) -> ApiResult<Option<(String, Option<String>, Uuid, chrono::DateTime<chrono::Utc>)>> {
    Ok(sqlx::query_as("SELECT directory_url, contact_email, credentials_secret_id, tos_agreed_at FROM acme_account WHERE id")
        .fetch_optional(&state.db)
        .await?)
}

async fn load_account(state: &AppState) -> anyhow::Result<Account> {
    let dir = directory(&state.cfg)?.ok_or_else(|| anyhow::anyhow!("automatic HTTPS is off"))?;
    let (url, _, secret, _) =
        account_row(state).await.map_err(|e| anyhow::anyhow!(e.message))?.ok_or_else(|| anyhow::anyhow!("CA terms not accepted yet"))?;
    anyhow::ensure!(url == dir.url, "the ACME account belongs to another CA; accept the terms again");
    let creds: AccountCredentials = serde_json::from_slice(&state.secrets.get(secret).await?)?;
    Ok(builder(&state.cfg)?.from_credentials(creds).await?)
}

/// Normalize the names of an order: DNS names only (HTTP-01 cannot prove wildcards or IPs).
pub fn order_hosts(hosts: &[String]) -> Result<Vec<String>, String> {
    let mut out = vec![];
    for h in hosts {
        if h.trim().starts_with('*') {
            return Err("wildcard names need DNS validation, which is not supported".into());
        }
        let n = rustgate_domain::host::normalize_route_host(h).map_err(|_| format!("'{}' is not a domain name", sanitize(h)))?;
        if n.parse::<std::net::IpAddr>().is_ok() || !n.contains('.') {
            return Err(format!("'{n}' must be a public domain name"));
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.is_empty() || out.len() > MAX_HOSTS {
        return Err(format!("between 1 and {MAX_HOSTS} names"));
    }
    out.sort();
    Ok(out)
}

/// Record a pending order and run it in the background.
pub async fn start_order(
    state: &AppState,
    gateway_id: Uuid,
    hosts: Vec<String>,
    certificate_id: Option<Uuid>,
    requested_by: Option<Uuid>,
) -> ApiResult<Uuid> {
    let id = Uuid::new_v4();
    let purpose = if certificate_id.is_some() { "renew" } else { "issue" };
    let r = sqlx::query(
        "INSERT INTO acme_orders (id, gateway_id, hosts, purpose, certificate_id, status, requested_by) VALUES ($1,$2,$3,$4,$5,'pending',$6)",
    )
    .bind(id)
    .bind(gateway_id)
    .bind(&hosts)
    .bind(purpose)
    .bind(certificate_id)
    .bind(requested_by)
    .execute(&state.db)
    .await;
    match r {
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23505") => {
            return Err(ApiError::conflict("acme_order_running", "A certificate for these names is already being requested"))
        }
        other => {
            other?;
        }
    }
    state.publish("acme", Some(id.to_string()));
    let st = state.clone();
    tokio::spawn(async move { run_order(st, id).await });
    Ok(id)
}

async fn set_step(state: &AppState, id: Uuid, step: &str) {
    let _ = sqlx::query("UPDATE acme_orders SET step = $2, updated_at = now() WHERE id = $1").bind(id).bind(step).execute(&state.db).await;
    state.publish("acme", Some(id.to_string()));
}

pub async fn run_order(state: AppState, id: Uuid) {
    let row: Option<(Uuid, Vec<String>, Option<Uuid>, Option<Uuid>)> =
        sqlx::query_as("SELECT gateway_id, hosts, certificate_id, requested_by FROM acme_orders WHERE id = $1 AND status = 'pending'")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some((gateway_id, hosts, cert_id, requested_by)) = row else { return };
    let outcome = tokio::time::timeout(Duration::from_secs(300), issue(&state, id, gateway_id, &hosts, cert_id)).await;
    let outcome = outcome.unwrap_or_else(|_| Err(anyhow::anyhow!("timed out waiting for the certificate authority")));
    let actor: Option<(Uuid, String)> = match requested_by {
        Some(u) => sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = $1")
            .bind(u)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .map(|(n,)| (u, n)),
        None => None,
    };
    let audit = |a: Audit<'static>| -> Audit<'_> {
        let a = a.scope(json!({"gateway_id": gateway_id}));
        match &actor {
            Some((u, n)) => a.actor(*u, n),
            None => a,
        }
    };
    match outcome {
        Ok((cid, version)) => {
            let _ = sqlx::query(
                "UPDATE acme_orders SET status = 'valid', step = 'done', certificate_id = $2, updated_at = now() WHERE id = $1",
            )
            .bind(id)
            .bind(cid)
            .execute(&state.db)
            .await;
            let _ = audit(Audit::new("acme.order", "certificate", "succeeded"))
                .resource(cid)
                .details(json!({"order_id": id, "hosts": hosts, "version": version}))
                .write(&state.db)
                .await;
            if cert_id.is_some() {
                let e = soc::internal_event(
                    "controller",
                    "controller:acme",
                    format!("acme:renewed:{cid}:{version}"),
                    "certificate.renewed",
                    "medium",
                    json!({"certificate_id": cid, "version": version, "hosts": hosts,
                           "action": "Go live to start serving the renewed certificate"}),
                );
                soc::emit(&state, e).await;
            }
        }
        Err(e) => {
            let detail = sanitize(&format!("{e:#}"));
            let code = error_code(&detail);
            tracing::warn!(order = %id, code, "ACME order failed");
            let _ = sqlx::query("UPDATE acme_orders SET status = 'failed', error_code = $2, error = $3, updated_at = now() WHERE id = $1")
                .bind(id)
                .bind(code)
                .bind(&detail)
                .execute(&state.db)
                .await;
            let _ = audit(Audit::new("acme.order", "certificate", "failed"))
                .resource(id)
                .details(json!({"order_id": id, "hosts": hosts, "error_code": code}))
                .write(&state.db)
                .await;
            let e = soc::internal_event(
                "controller",
                "controller:acme",
                format!("acme:failed:{id}"),
                "certificate.acme_failed",
                if cert_id.is_some() { "high" } else { "medium" },
                json!({"order_id": id, "hosts": hosts, "error_code": code}),
            );
            soc::emit(&state, e).await;
        }
    }
    state.publish("acme", Some(id.to_string()));
    state.publish("certificates", None);
}

async fn issue(state: &AppState, id: Uuid, gateway_id: Uuid, hosts: &[String], cert_id: Option<Uuid>) -> anyhow::Result<(Uuid, i64)> {
    let gw = load_gateway(&state.db, gateway_id).await?.ok_or_else(|| anyhow::anyhow!("gateway not found"))?;
    let account = load_account(state).await?;
    set_step(state, id, "ordering").await;
    let identifiers: Vec<Identifier> = hosts.iter().map(|h| Identifier::Dns(h.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    let polling = RetryPolicy::new().initial_delay(Duration::from_millis(500)).backoff(1.5).timeout(Duration::from_secs(120));

    let mut staged: Vec<String> = vec![];
    let validated: anyhow::Result<OrderStatus> = async {
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz?;
                match authz.status {
                    instant_acme::AuthorizationStatus::Pending => {}
                    instant_acme::AuthorizationStatus::Valid => continue,
                    other => anyhow::bail!("authorization is {other:?}"),
                }
                let mut ch =
                    authz.challenge(ChallengeType::Http01).ok_or_else(|| anyhow::anyhow!("the CA offered no HTTP-01 challenge"))?;
                let answer = ch.key_authorization();
                state
                    .gateway_client
                    .put_acme_challenge(&gw.proxy_admin_url, &ch.token, answer.as_str())
                    .await
                    .map_err(|e| anyhow::anyhow!("proxy admin API: {e}"))?;
                staged.push(ch.token.clone());
                ch.set_ready().await?;
            }
        }
        set_step(state, id, "validating").await;
        let status = order.poll_ready(&polling).await?;
        if status != OrderStatus::Ready {
            // Collect the CA's reason from the failed challenges.
            let mut reasons = vec![];
            let mut authorizations = order.authorizations();
            while let Some(Ok(a)) = authorizations.next().await {
                for c in &a.challenges {
                    if let Some(p) = &c.error {
                        reasons.push(format!("{}: {}", p.r#type.as_deref().unwrap_or("error"), p.detail.as_deref().unwrap_or("")));
                    }
                }
            }
            anyhow::bail!("validation failed: {}", reasons.join("; "));
        }
        Ok(status)
    }
    .await;
    for token in &staged {
        let _ = state.gateway_client.delete_acme_challenge(&gw.proxy_admin_url, token).await;
    }
    validated?;

    set_step(state, id, "issuing").await;
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(hosts.to_vec())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    order.finalize_csr(csr.der()).await?;
    let chain = order.poll_certificate(&polling).await?;
    let key_pem = key.serialize_pem();
    let info = validate_upload(&chain, &key_pem, state.clock.now(), hosts).map_err(|e| anyhow::anyhow!("issued certificate: {e}"))?;
    set_step(state, id, "storing").await;
    let stored = store_version(
        state,
        NewVersion {
            gateway_id,
            certificate_id: cert_id,
            name: Some(hosts[0].clone()),
            info: &info,
            cert_pem: &chain,
            key_pem: &key_pem,
            source: "acme",
            acme_hosts: Some(hosts),
            actor: None,
            action: if cert_id.is_some() { "certificates.renew" } else { "certificates.issue" },
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!(e.message))?;
    Ok(stored)
}

/// Worker: renew ACME certificates 30 days before expiry (with a back-off after failures).
pub async fn renew_due(state: AppState) -> anyhow::Result<()> {
    if directory(&state.cfg)?.is_none() || account_row(&state).await.map_err(|e| anyhow::anyhow!(e.message))?.is_none() {
        return Ok(());
    }
    let due: Vec<(Uuid, Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT c.id, c.gateway_id, c.acme_hosts FROM certificates c
         JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version
         WHERE c.source = 'acme' AND c.archived_at IS NULL AND c.acme_hosts IS NOT NULL
           AND v.not_after < $1 + make_interval(days => $2)
           AND NOT EXISTS (SELECT 1 FROM acme_orders o WHERE o.certificate_id = c.id
                           AND (o.status = 'pending' OR (o.status = 'failed' AND o.updated_at > $1 - make_interval(hours => $3))))",
    )
    .bind(state.clock.now())
    .bind(RENEW_BEFORE_DAYS as i32)
    .bind(RETRY_AFTER_HOURS as i32)
    .fetch_all(&state.db)
    .await?;
    for (cid, gw, hosts) in due {
        if let Err(e) = start_order(&state, gw, hosts, Some(cid), None).await {
            tracing::warn!(certificate = %cid, error = %e.message, "renewal not started");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws02_order_hosts_are_public_dns_names() {
        assert_eq!(order_hosts(&["Shop.Example.com".into(), "shop.example.com".into()]), Ok(vec!["shop.example.com".into()]));
        assert!(order_hosts(&["*.example.com".into()]).unwrap_err().contains("wildcard"));
        assert!(order_hosts(&["10.0.0.1".into()]).is_err());
        assert!(order_hosts(&["localhost".into()]).is_err());
        assert!(order_hosts(&[]).is_err());
        assert!(order_hosts(&(0..11).map(|i| format!("h{i}.example.com")).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn ws02_ca_text_is_sanitized_and_coded() {
        let s = sanitize(&format!("bad\u{1b}[31m\nline {}", "x".repeat(1000)));
        assert!(!s.contains('\u{1b}') && !s.contains('\n') && s.chars().count() <= 401);
        assert_eq!(error_code("urn:ietf:params:acme:error:connection: refused"), "acme_unreachable");
        assert_eq!(error_code("urn:ietf:params:acme:error:rateLimited"), "acme_rate_limited");
        assert_eq!(error_code("proxy admin API: unavailable"), "acme_gateway_unavailable");
        assert_eq!(error_code("something else"), "acme_failed");
    }

    #[test]
    fn ws02_directory_is_off_by_default_and_https_only() {
        use clap::Parser;
        let base = ["c", "--database-url", "postgres://x", "--master-key-file", "/k", "--proxy-admin-token-file", "/t"];
        let cfg = Config::parse_from(base);
        assert_eq!(directory(&cfg).unwrap(), None);
        let cfg = Config::parse_from([&base[..], &["--acme-directory", "letsencrypt-staging"]].concat());
        assert!(directory(&cfg).unwrap().unwrap().staging);
        let cfg = Config::parse_from([&base[..], &["--acme-directory", "http://ca.example/dir"]].concat());
        assert!(directory(&cfg).is_err());
    }
}
