//! Internal CA for agent and collector mutual TLS.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::crypto::SecretStore;

pub struct Pki {
    pub ca_pem: String,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

pub fn fingerprint_der(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

impl Pki {
    /// Load the CA from the database, creating it on first start.
    pub async fn load_or_create(db: &PgPool, secrets: &Arc<dyn SecretStore>) -> anyhow::Result<Pki> {
        let row: Option<(serde_json::Value,)> = sqlx::query_as("SELECT value FROM system_state WHERE key = 'agent_ca'")
            .fetch_optional(db)
            .await?;
        if let Some((v,)) = row {
            let cert_pem = v["cert_pem"].as_str().unwrap_or_default().to_string();
            let secret_id: uuid::Uuid = v["key_secret_id"].as_str().unwrap_or_default().parse()?;
            let key_pem = String::from_utf8(secrets.get(secret_id).await?)?;
            let ca_key = KeyPair::from_pem(&key_pem)?;
            let params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
            let ca_cert = params.self_signed(&ca_key)?;
            return Ok(Pki {
                ca_pem: cert_pem,
                ca_cert,
                ca_key,
            });
        }
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "RustGate Agent CA");
        dn.push(DnType::OrganizationName, "RustGate");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        params.not_before = time_now() - time::Duration::days(1);
        params.not_after = time_now() + time::Duration::days(3650);
        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();
        let secret_id = secrets.put("agent_ca_key", ca_key.serialize_pem().as_bytes()).await?;
        let inserted = sqlx::query("INSERT INTO system_state (key, value) VALUES ('agent_ca', $1) ON CONFLICT (key) DO NOTHING")
            .bind(serde_json::json!({"cert_pem": ca_pem, "key_secret_id": secret_id.to_string()}))
            .execute(db)
            .await?;
        if inserted.rows_affected() == 0 {
            // another process created it concurrently
            return Box::pin(Self::load_or_create(db, secrets)).await;
        }
        Ok(Pki { ca_pem, ca_cert, ca_key })
    }

    /// Sign an agent/collector CSR. The subject is overwritten with the controller-chosen
    /// identity so the client cannot choose its own name.
    pub fn sign_client_csr(&self, csr_pem: &str, identity: &str) -> anyhow::Result<(String, String)> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, identity);
        dn.push(DnType::OrganizationName, "RustGate");
        csr.params.distinguished_name = dn;
        csr.params.subject_alt_names = vec![];
        csr.params.is_ca = IsCa::ExplicitNoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr.params.not_before = time_now() - time::Duration::minutes(5);
        csr.params.not_after = time_now() + time::Duration::days(90);
        let cert = csr.signed_by(&self.ca_cert, &self.ca_key)?;
        Ok((cert.pem(), fingerprint_der(cert.der())))
    }

    /// Issue the agent listener's server certificate.
    pub fn issue_server_cert(&self, names: &[String]) -> anyhow::Result<(String, String)> {
        let mut params = CertificateParams::new(names.to_vec())?;
        params.distinguished_name.push(DnType::CommonName, "rustgate-controller");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = time_now() - time::Duration::minutes(5);
        params.not_after = time_now() + time::Duration::days(30);
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key)?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}

fn time_now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}
