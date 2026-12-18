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

#[async_trait]
pub trait GatewayClient: Send + Sync {
    async fn put_certificate(&self, base_url: &str, m: &CertificateMaterial) -> Result<(), GatewayError>;
    async fn put_snapshot(&self, base_url: &str, env: &SnapshotEnvelope) -> Result<ActivationResult, GatewayError>;
    async fn status(&self, base_url: &str) -> Result<ProxyStatus, GatewayError>;
}

pub struct HttpGatewayClient {
    client: reqwest::Client,
    token: String,
}

impl HttpGatewayClient {
    pub fn new(token: String) -> Self {
        Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .connect_timeout(Duration::from_secs(3))
                .build()
                .expect("http client"),
            token,
        }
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
        let r = self
            .client
            .put(format!("{base_url}/v1/certificates"))
            .bearer_auth(&self.token)
            .json(m)
            .send()
            .await
            .map_err(Self::classify)?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(Self::decode_err(r).await)
        }
    }

    async fn put_snapshot(&self, base_url: &str, env: &SnapshotEnvelope) -> Result<ActivationResult, GatewayError> {
        let r = self
            .client
            .put(format!("{base_url}/v1/snapshot"))
            .bearer_auth(&self.token)
            .json(env)
            .send()
            .await
            .map_err(Self::classify)?;
        if r.status().is_success() {
            r.json().await.map_err(|e| GatewayError::Unknown(e.to_string()))
        } else {
            Err(Self::decode_err(r).await)
        }
    }

    async fn status(&self, base_url: &str) -> Result<ProxyStatus, GatewayError> {
        let r = self
            .client
            .get(format!("{base_url}/v1/status"))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(Self::classify)?;
        if r.status().is_success() {
            r.json().await.map_err(|e| GatewayError::Unknown(e.to_string()))
        } else {
            Err(Self::decode_err(r).await)
        }
    }
}
