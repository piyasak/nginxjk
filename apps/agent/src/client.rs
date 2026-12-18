//! Enrollment and mutual-TLS client for the controller agent listener. Shared by the
//! agent and the collector.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rustgate_contracts::agent::{EnrollRequest, EnrollResponse};

pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
    pub identity_id: String,
    pub cluster_id: String,
}

fn write_private(path: &Path, data: &str) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn state_paths(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    (dir.join("identity.crt"), dir.join("identity.key"), dir.join("controller-ca.crt"), dir.join("identity.json"))
}

impl Identity {
    pub fn load(dir: &Path) -> anyhow::Result<Option<Identity>> {
        let (c, k, ca, meta) = state_paths(dir);
        if !c.exists() || !k.exists() || !ca.exists() {
            return Ok(None);
        }
        let m: serde_json::Value = serde_json::from_slice(&std::fs::read(meta)?)?;
        Ok(Some(Identity {
            cert_pem: std::fs::read_to_string(c)?,
            key_pem: std::fs::read_to_string(k)?,
            ca_pem: std::fs::read_to_string(ca)?,
            identity_id: m["identity_id"].as_str().unwrap_or_default().into(),
            cluster_id: m["cluster_id"].as_str().unwrap_or_default().into(),
        }))
    }

    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        let (c, k, ca, meta) = state_paths(dir);
        write_private(&k, &self.key_pem)?;
        write_private(&c, &self.cert_pem)?;
        write_private(&ca, &self.ca_pem)?;
        write_private(&meta, &serde_json::json!({"identity_id": self.identity_id, "cluster_id": self.cluster_id}).to_string())?;
        Ok(())
    }
}

/// Enroll with a single-use token. The controller CA must be supplied out of band
/// (shown with the token) so the first connection is already authenticated.
pub async fn enroll(controller: &str, ca_pem: &str, token: &str, kind: &str, name: &str, state_dir: &Path) -> anyhow::Result<Identity> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    let csr = params.serialize_request(&key)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes())?)
        .timeout(Duration::from_secs(20))
        .build()?;
    let resp = client
        .post(format!("{}/agent/v1/enroll", controller.trim_end_matches('/')))
        .json(&EnrollRequest {
            token: token.trim().to_string(),
            csr_pem: csr.pem()?,
            kind: kind.into(),
            name: name.into(),
        })
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("enrollment refused: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let r: EnrollResponse = resp.json().await?;
    let id = Identity {
        cert_pem: r.certificate_pem,
        key_pem: key.serialize_pem(),
        ca_pem: r.ca_pem,
        identity_id: r.identity_id.to_string(),
        cluster_id: r.cluster_id.to_string(),
    };
    id.save(state_dir)?;
    Ok(id)
}

/// HTTP client presenting the enrolled certificate and trusting only the controller CA.
pub fn mtls_client(id: &Identity) -> anyhow::Result<reqwest::Client> {
    let ident = reqwest::Identity::from_pem(format!("{}\n{}", id.cert_pem, id.key_pem).as_bytes())?;
    Ok(reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(id.ca_pem.as_bytes())?)
        .identity(ident)
        .timeout(Duration::from_secs(30))
        .build()?)
}
