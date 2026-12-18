//! Certificate inspection for uploads (PX-03). Only metadata leaves this module; private
//! key material is used solely to prove the key matches the certificate.

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::Pem;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CertError {
    #[error("certificate PEM could not be parsed")]
    InvalidCertificate,
    #[error("private key PEM could not be parsed")]
    InvalidKey,
    #[error("certificate has expired")]
    Expired,
    #[error("certificate is not yet valid")]
    NotYetValid,
    #[error("private key does not match the certificate")]
    KeyMismatch,
    #[error("certificate does not cover host {0}")]
    HostNotCovered(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub fingerprint_sha256: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub chain_len: usize,
}

/// Parse the leaf certificate metadata (no key check).
pub fn parse_certificate(cert_pem: &str) -> Result<CertInfo, CertError> {
    let pems: Vec<Pem> = Pem::iter_from_buffer(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CertError::InvalidCertificate)?;
    let certs: Vec<&Pem> = pems.iter().filter(|p| p.label == "CERTIFICATE").collect();
    let leaf = certs.first().ok_or(CertError::InvalidCertificate)?;
    let x = leaf.parse_x509().map_err(|_| CertError::InvalidCertificate)?;
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = x.subject_alternative_name() {
        for n in &ext.value.general_names {
            match n {
                GeneralName::DNSName(d) => sans.push(d.to_ascii_lowercase()),
                GeneralName::IPAddress(b) if b.len() == 4 => {
                    sans.push(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
                }
                _ => {}
            }
        }
    }
    let ts = |t: i64| Utc.timestamp_opt(t, 0).single().unwrap_or_default();
    Ok(CertInfo {
        subject: x.subject().to_string(),
        issuer: x.issuer().to_string(),
        sans,
        fingerprint_sha256: hex::encode(Sha256::digest(&leaf.contents)),
        not_before: ts(x.validity().not_before.timestamp()),
        not_after: ts(x.validity().not_after.timestamp()),
        chain_len: certs.len(),
    })
}

/// True when a SAN covers `host` (single-label wildcard support).
pub fn san_covers(san: &str, host: &str) -> bool {
    let san = san.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if let Some(suffix) = san.strip_prefix("*.") {
        match host.split_once('.') {
            Some((label, rest)) => !label.is_empty() && rest == suffix,
            None => false,
        }
    } else {
        san == host
    }
}

/// Full upload validation: parse, validity window, key match and host coverage.
pub fn validate_upload(
    cert_pem: &str,
    key_pem: &str,
    now: DateTime<Utc>,
    hosts: &[String],
) -> Result<CertInfo, CertError> {
    let info = parse_certificate(cert_pem)?;
    if info.not_after <= now {
        return Err(CertError::Expired);
    }
    if info.not_before > now {
        return Err(CertError::NotYetValid);
    }
    key_matches(cert_pem, key_pem)?;
    for h in hosts {
        if !info.sans.iter().any(|s| san_covers(s, h)) {
            return Err(CertError::HostNotCovered(h.clone()));
        }
    }
    Ok(info)
}

/// Check that `key_pem` is the private key for the leaf certificate in `cert_pem`.
pub fn key_matches(cert_pem: &str, key_pem: &str) -> Result<(), CertError> {
    let kp = rcgen::KeyPair::from_pem(key_pem).map_err(|_| CertError::InvalidKey)?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| CertError::InvalidCertificate)?;
    let x = pem.parse_x509().map_err(|_| CertError::InvalidCertificate)?;
    let cert_spki = x.tbs_certificate.subject_pki.raw;
    if kp.public_key_der() != cert_spki {
        return Err(CertError::KeyMismatch);
    }
    Ok(())
}

/// Expiry alert threshold reached (30, 14 or 7 days), most urgent first.
pub fn expiry_alert_level(not_after: DateTime<Utc>, now: DateTime<Utc>) -> Option<u32> {
    let days = (not_after - now).num_seconds() as f64 / 86_400.0;
    [7u32, 14, 30].into_iter().find(|t| days <= *t as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use rcgen::{CertificateParams, KeyPair};

    fn make(hosts: &[&str], days_valid: i64, offset_days: i64) -> (String, String) {
        let mut p = CertificateParams::new(hosts.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let now = time_now();
        p.not_before = now + time::Duration::days(offset_days);
        p.not_after = now + time::Duration::days(offset_days + days_valid);
        let k = KeyPair::generate().unwrap();
        let c = p.self_signed(&k).unwrap();
        (c.pem(), k.serialize_pem())
    }

    fn time_now() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    #[test]
    fn px03_accepts_valid_and_reports_metadata() {
        let (c, k) = make(&["grafana.example.test"], 90, -1);
        let info = validate_upload(&c, &k, Utc::now(), &["grafana.example.test".into()]).unwrap();
        assert_eq!(info.sans, vec!["grafana.example.test"]);
        assert_eq!(info.fingerprint_sha256.len(), 64);
    }

    #[test]
    fn px03_rejects_expired_mismatched_wrong_host() {
        let (c, k) = make(&["a.test"], 1, -10);
        assert_eq!(validate_upload(&c, &k, Utc::now(), &[]), Err(CertError::Expired));
        let (c1, _) = make(&["a.test"], 90, -1);
        let (_, k2) = make(&["a.test"], 90, -1);
        assert_eq!(validate_upload(&c1, &k2, Utc::now(), &[]), Err(CertError::KeyMismatch));
        let (c3, k3) = make(&["a.test"], 90, -1);
        assert_eq!(
            validate_upload(&c3, &k3, Utc::now(), &["b.test".into()]),
            Err(CertError::HostNotCovered("b.test".into()))
        );
        assert_eq!(validate_upload("junk", &k3, Utc::now(), &[]), Err(CertError::InvalidCertificate));
    }

    #[test]
    fn px03_wildcards_cover_one_label() {
        assert!(san_covers("*.example.test", "a.example.test"));
        assert!(!san_covers("*.example.test", "a.b.example.test"));
        assert!(!san_covers("*.example.test", "example.test"));
    }

    #[test]
    fn px03_expiry_thresholds() {
        let now = Utc::now();
        assert_eq!(expiry_alert_level(now + Duration::days(40), now), None);
        assert_eq!(expiry_alert_level(now + Duration::days(30), now), Some(30));
        assert_eq!(expiry_alert_level(now + Duration::days(13), now), Some(14));
        assert_eq!(expiry_alert_level(now + Duration::days(6), now), Some(7));
    }
}
