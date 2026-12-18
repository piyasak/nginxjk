//! Typed notification interface and HTTPS webhook implementation (SOC-05).

use std::time::Duration;

use async_trait::async_trait;

#[async_trait]
pub trait Notifier: Send + Sync {
    /// POST a signed JSON payload. Returns the HTTP status or a safe error string.
    async fn post(&self, url: &str, body: Vec<u8>, headers: Vec<(String, String)>) -> Result<u16, String>;
}

pub struct WebhookNotifier {
    client: reqwest::Client,
}

impl WebhookNotifier {
    pub fn new(extra_ca_pem: Option<&str>) -> anyhow::Result<Self> {
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        if let Some(pem) = extra_ca_pem {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes())?);
        }
        Ok(Self { client: b.build()? })
    }
}

#[async_trait]
impl Notifier for WebhookNotifier {
    async fn post(&self, url: &str, body: Vec<u8>, headers: Vec<(String, String)>) -> Result<u16, String> {
        let mut req = self.client.post(url).header("content-type", "application/json").body(body);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        match req.send().await {
            Ok(r) => Ok(r.status().as_u16()),
            Err(e) if e.is_timeout() => Err("timeout".into()),
            Err(e) if e.is_connect() => Err("connection failed".into()),
            Err(_) => Err("request failed".into()),
        }
    }
}

/// Validate a webhook URL against the HTTPS-only allowlist.
pub fn check_webhook_url(url: &str, allowlist: &[String]) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err("webhook URL must use https".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook URL must not embed credentials".into());
    }
    let host = parsed.host_str().ok_or("webhook URL needs a host")?.to_ascii_lowercase();
    if !allowlist.iter().any(|a| !a.is_empty() && a.eq_ignore_ascii_case(&host)) {
        return Err(format!("host {host} is not in the webhook allowlist"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soc05_allowlist_https_only() {
        let allow = vec!["hooks.example.test".to_string()];
        assert!(check_webhook_url("https://hooks.example.test/x", &allow).is_ok());
        assert!(check_webhook_url("http://hooks.example.test/x", &allow).is_err());
        assert!(check_webhook_url("https://evil.test/x", &allow).is_err());
        assert!(check_webhook_url("https://u:p@hooks.example.test/x", &allow).is_err());
    }
}
