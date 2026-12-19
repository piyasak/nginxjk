//! Typed client for the proxy admin API.

use std::time::Duration;

use async_trait::async_trait;
use rustgate_contracts::proxy::{ActivationResult, CertificateMaterial, ProxyError, ProxyStatus};
use rustgate_contracts::snapshot::SnapshotEnvelope;

#[derive(Debug)]
pub enum GatewayError {
    /// The proxy validated and refused the request; nothing changed.
    Rejected(ProxyError),
    /// The request outcome is unknown (timeout, connection lost after sending).
    Unknown(String),
    /// The proxy could not be reached before sending.
    Unavailable(String),
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GatewayError::Rejected(e) => write!(f, "rejected: {} ({})", e.message, e.code),
            GatewayError::Unknown(e) => write!(f, "outcome unknown: {e}"),
            GatewayError::Unavailable(e) => write!(f, "unavailable: {e}"),
        }
    }
}

/// How the controller may reach a proxy admin URL.
#[derive(Debug, PartialEq, Eq)]
pub enum AdminLink {
    /// `https://` with a configured admin CA: PQ-only TLS.
    PqTls,
    /// `http://` to a loopback address (single-host development).
    PlainLoopback,
    /// `http://` to another host, explicitly allowed by the operator.
    PlainAllowed,
}

/// Check the admin URL against the TLS configuration before anything is sent.
pub fn admin_link(url: &str, has_ca: bool, allow_plaintext: bool) -> anyhow::Result<AdminLink> {
    let u = reqwest::Url::parse(url).map_err(|e| anyhow::anyhow!("proxy admin URL {url:?}: {e}"))?;
    match u.scheme() {
        "https" if has_ca => Ok(AdminLink::PqTls),
        "https" => anyhow::bail!("proxy admin URL is https:// but RUSTGATE_PROXY_ADMIN_CA_FILE is not set"),
        "http" => {
            let host = u.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']');
            let loopback =
                host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
            if loopback {
                Ok(AdminLink::PlainLoopback)
            } else if allow_plaintext {
                Ok(AdminLink::PlainAllowed)
            } else {
                anyhow::bail!(
                    "proxy admin URL {url} is plain HTTP to a non-loopback host; use https:// with RUSTGATE_PROXY_ADMIN_CA_FILE \
                     (or set RUSTGATE_ALLOW_PLAINTEXT_PROXY_ADMIN=true to accept the risk)"
                )
            }
        }
        other => anyhow::bail!("proxy admin URL scheme {other:?} is not supported"),
    }
}

#[async_trait]
pub trait GatewayClient: Send + Sync {
    async fn put_certificate(&self, base_url: &str, m: &CertificateMaterial) -> Result<(), GatewayError>;
    async fn put_snapshot(&self, base_url: &str, env: &SnapshotEnvelope) -> Result<ActivationResult, GatewayError>;
    async fn status(&self, base_url: &str) -> Result<ProxyStatus, GatewayError>;
    /// Stage an ACME HTTP-01 answer on the proxy (served before routing).
    async fn put_acme_challenge(&self, base_url: &str, token: &str, key_authorization: &str) -> Result<(), GatewayError>;
    async fn delete_acme_challenge(&self, base_url: &str, token: &str) -> Result<(), GatewayError>;
}

pub struct HttpGatewayClient {
    client: reqwest::Client,
    token: String,
}

impl HttpGatewayClient {
    /// `admin_ca_pem`: CA of the proxy admin certificate. With it, `https://` admin URLs
    /// are trusted only for that CA and use TLS 1.3 with X25519MLKEM768 only (D-020).
    pub fn new(token: String, admin_ca_pem: Option<&str>) -> anyhow::Result<Self> {
        let mut b = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(10)).connect_timeout(Duration::from_secs(3));
        if let Some(ca) = admin_ca_pem {
            b = b.use_preconfigured_tls(rustgate_pqtls::client_config(rustgate_pqtls::KxPolicy::PqOnly, ca, None)?);
        }
        Ok(Self { client: b.build()?, token })
    }

    fn classify(e: reqwest::Error) -> GatewayError {
        if e.is_connect() {
            GatewayError::Unavailable(e.to_string())
        } else {
            GatewayError::Unknown(e.to_string())
        }
    }

    async fn decode_err(resp: reqwest::Response) -> GatewayError {
        let status = resp.status();
        match resp.json::<ProxyError>().await {
            Ok(e) if status.as_u16() == 422 => GatewayError::Rejected(e),
            Ok(e) => GatewayError::Unknown(format!("{status}: {}", e.message)),
            Err(_) => GatewayError::Unknown(format!("unexpected status {status}")),
        }
    }
}

#[async_trait]
impl GatewayClient for HttpGatewayClient {
    async fn put_certificate(&self, base_url: &str, m: &CertificateMaterial) -> Result<(), GatewayError> {
        let r =
            self.client.put(format!("{base_url}/v1/certificates")).bearer_auth(&self.token).json(m).send().await.map_err(Self::classify)?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(Self::decode_err(r).await)
        }
    }

    async fn put_snapshot(&self, base_url: &str, env: &SnapshotEnvelope) -> Result<ActivationResult, GatewayError> {
        let r =
            self.client.put(format!("{base_url}/v1/snapshot")).bearer_auth(&self.token).json(env).send().await.map_err(Self::classify)?;
        if r.status().is_success() {
            r.json().await.map_err(|e| GatewayError::Unknown(e.to_string()))
        } else {
            Err(Self::decode_err(r).await)
        }
    }

    async fn status(&self, base_url: &str) -> Result<ProxyStatus, GatewayError> {
        let r = self.client.get(format!("{base_url}/v1/status")).bearer_auth(&self.token).send().await.map_err(Self::classify)?;
        if r.status().is_success() {
            r.json().await.map_err(|e| GatewayError::Unknown(e.to_string()))
        } else {
            Err(Self::decode_err(r).await)
        }
    }

    async fn put_acme_challenge(&self, base_url: &str, token: &str, key_authorization: &str) -> Result<(), GatewayError> {
        let url = acme_url(base_url, token)?;
        let body = serde_json::json!({"key_authorization": key_authorization, "ttl_secs": 600});
        let r = self.client.put(url).bearer_auth(&self.token).json(&body).send().await.map_err(Self::classify)?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(Self::decode_err(r).await)
        }
    }

    async fn delete_acme_challenge(&self, base_url: &str, token: &str) -> Result<(), GatewayError> {
        let r = self.client.delete(acme_url(base_url, token)?).bearer_auth(&self.token).send().await.map_err(Self::classify)?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(Self::decode_err(r).await)
        }
    }
}

/// Tokens come from the CA: only base64url is put into the admin URL path.
fn acme_url(base_url: &str, token: &str) -> Result<String, GatewayError> {
    if token.is_empty() || token.len() > 128 || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(GatewayError::Rejected(ProxyError {
            code: "invalid_challenge".into(),
            message: "ACME token is not base64url".into(),
            issues: vec![],
        }));
    }
    Ok(format!("{base_url}/v1/acme-challenges/{token}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq03_admin_link_requires_tls_off_loopback() {
        assert_eq!(admin_link("https://proxy:9180", true, false).unwrap(), AdminLink::PqTls);
        assert!(admin_link("https://proxy:9180", false, false).unwrap_err().to_string().contains("RUSTGATE_PROXY_ADMIN_CA_FILE"));
        for u in ["http://127.0.0.1:9180", "http://localhost:9180", "http://[::1]:9180"] {
            assert_eq!(admin_link(u, false, false).unwrap(), AdminLink::PlainLoopback, "{u}");
        }
        assert!(admin_link("http://proxy:9180", false, false).unwrap_err().to_string().contains("plain HTTP"));
        assert!(admin_link("http://10.0.0.5:9180", true, false).is_err(), "a CA does not make plain HTTP safe");
        assert_eq!(admin_link("http://proxy:9180", false, true).unwrap(), AdminLink::PlainAllowed);
        assert!(admin_link("ftp://proxy", true, true).is_err());
    }
}
