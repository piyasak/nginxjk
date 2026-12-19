//! Post-quantum key exchange for every TLS connection RustGate makes or accepts.
//!
//! RustGate uses the hybrid group `X25519MLKEM768` (ML-KEM-768 combined with X25519,
//! IANA 0x11EC, draft-ietf-tls-ecdhe-mlkem). A recorded session stays confidential
//! unless *both* ML-KEM-768 and X25519 are broken. ML-KEM is TLS 1.3 only.
//!
//! Two policies:
//! - [`KxPolicy::PqOnly`]: links where RustGate controls both ends (agent and collector
//!   mTLS, the controller → proxy admin API). Only `X25519MLKEM768` and only TLS 1.3, so a
//!   peer that cannot do ML-KEM-768 is refused instead of silently downgraded.
//! - [`KxPolicy::PqPreferred`]: links to software RustGate does not control (browsers,
//!   upstream services, webhook receivers). `X25519MLKEM768` first, classical groups as
//!   fallback for peers that do not support it yet.
//!
//! Rustls configurations come from here; the proxy's OpenSSL listener and upstream
//! connector use the matching group strings ([`KxPolicy::openssl_groups`]).

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, SupportedProtocolVersion};

/// The hybrid group every RustGate link prefers. IANA codepoint 0x11EC.
pub const HYBRID_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;
/// Its name as TLS libraries and logs spell it.
pub const HYBRID_GROUP_NAME: &str = "X25519MLKEM768";

static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KxPolicy {
    PqOnly,
    PqPreferred,
}

#[derive(Debug, thiserror::Error)]
#[error("unknown key-exchange policy {0:?}: use pq-only or pq-preferred")]
pub struct UnknownPolicy(String);

impl std::str::FromStr for KxPolicy {
    type Err = UnknownPolicy;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pq-only" => Ok(Self::PqOnly),
            "pq-preferred" => Ok(Self::PqPreferred),
            other => Err(UnknownPolicy(other.to_string())),
        }
    }
}

impl std::fmt::Display for KxPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PqOnly => "pq-only",
            Self::PqPreferred => "pq-preferred",
        })
    }
}

impl KxPolicy {
    /// Rustls key-exchange groups, most preferred first.
    pub fn kx_groups(self) -> Vec<&'static dyn SupportedKxGroup> {
        use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
        match self {
            Self::PqOnly => vec![X25519MLKEM768],
            Self::PqPreferred => vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1],
        }
    }

    /// The same policy as an OpenSSL (3.5+) groups list for `SSL_CTX_set1_groups_list`.
    pub fn openssl_groups(self) -> &'static str {
        match self {
            Self::PqOnly => "X25519MLKEM768",
            Self::PqPreferred => "X25519MLKEM768:X25519:prime256v1:secp384r1",
        }
    }

    /// TLS versions: ML-KEM exists only in TLS 1.3, so pq-only cannot allow 1.2.
    pub fn versions(self) -> &'static [&'static SupportedProtocolVersion] {
        match self {
            Self::PqOnly => TLS13_ONLY,
            Self::PqPreferred => rustls::ALL_VERSIONS,
        }
    }

    /// An aws-lc-rs provider restricted to this policy's groups.
    pub fn provider(self) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider { kx_groups: self.kx_groups(), ..aws_lc_rs::default_provider() })
    }
}

/// Install the pq-preferred provider as the process default, so libraries that build
/// their own rustls config (reqwest, sqlx) also offer `X25519MLKEM768` first. Call it
/// first thing in `main` and in test helpers; repeated calls are harmless.
pub fn install_default() {
    let _ = CryptoProvider::install_default(Arc::unwrap_or_clone(KxPolicy::PqPreferred.provider()));
}

/// Parse a PEM bundle into certificates.
pub fn certs_from_pem(pem: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<_, _>>()?;
    anyhow::ensure!(!certs.is_empty(), "no certificate in PEM");
    Ok(certs)
}

/// Parse the first private key in a PEM document.
pub fn key_from_pem(pem: &str) -> anyhow::Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut pem.as_bytes())?.ok_or_else(|| anyhow::anyhow!("no private key in PEM"))
}

/// Root store from a PEM CA bundle.
pub fn roots_from_pem(pem: &str) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs_from_pem(pem)? {
        roots.add(c)?;
    }
    Ok(roots)
}

/// Server config with a single certificate and no client authentication.
pub fn server_config(policy: KxPolicy, cert_pem: &str, key_pem: &str) -> anyhow::Result<rustls::ServerConfig> {
    Ok(rustls::ServerConfig::builder_with_provider(policy.provider())
        .with_protocol_versions(policy.versions())?
        .with_no_client_auth()
        .with_single_cert(certs_from_pem(cert_pem)?, key_from_pem(key_pem)?)?)
}

/// Server config that verifies client certificates against `client_ca_pem` when presented.
/// With `require_client_cert` false, unauthenticated clients may connect (enrolment);
/// the application still decides what each request may do.
pub fn mtls_server_config(
    policy: KxPolicy,
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: &str,
    require_client_cert: bool,
) -> anyhow::Result<rustls::ServerConfig> {
    let provider = policy.provider();
    let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots_from_pem(client_ca_pem)?), provider.clone());
    let verifier = if require_client_cert { builder.build()? } else { builder.allow_unauthenticated().build()? };
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(policy.versions())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs_from_pem(cert_pem)?, key_from_pem(key_pem)?)?)
}

/// Client config trusting only `ca_pem`, optionally presenting a client certificate.
pub fn client_config(policy: KxPolicy, ca_pem: &str, identity: Option<(&str, &str)>) -> anyhow::Result<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(policy.provider())
        .with_protocol_versions(policy.versions())?
        .with_root_certificates(roots_from_pem(ca_pem)?);
    Ok(match identity {
        Some((cert, key)) => builder.with_client_auth_cert(certs_from_pem(cert)?, key_from_pem(key)?)?,
        None => builder.with_no_client_auth(),
    })
}

/// Client config that accepts exactly one server certificate (the leaf in `cert_pem`),
/// whatever name it carries. For local probes of a service whose own certificate file is
/// at hand (container health checks); everything else uses [`client_config`].
pub fn pinned_client_config(policy: KxPolicy, cert_pem: &str) -> anyhow::Result<rustls::ClientConfig> {
    let leaf = certs_from_pem(cert_pem)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no certificate in PEM"))?;
    let provider = policy.provider();
    let verifier = Arc::new(PinnedLeaf { leaf, algs: provider.signature_verification_algorithms });
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(policy.versions())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

#[derive(Debug)]
struct PinnedLeaf {
    leaf: CertificateDer<'static>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedLeaf {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.leaf.as_ref() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// The group a finished handshake negotiated, spelled for logs (e.g. `X25519MLKEM768`).
pub fn group_name(group: Option<NamedGroup>) -> String {
    match group {
        Some(NamedGroup::X25519MLKEM768) => HYBRID_GROUP_NAME.to_string(),
        Some(g) => format!("{g:?}"),
        None => "none".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pki() -> (String, String, String, String) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().signed_by(&key, &ca_cert, &ca_key).unwrap();
        let ckey = rcgen::KeyPair::generate().unwrap();
        let client = rcgen::CertificateParams::new(vec!["agent".into()]).unwrap().signed_by(&ckey, &ca_cert, &ca_key).unwrap();
        (ca_cert.pem(), leaf.pem(), key.serialize_pem(), format!("{}\n{}", client.pem(), ckey.serialize_pem()))
    }

    /// Handshake over an in-memory pipe; returns (client group, server group) or the error.
    async fn handshake(server: rustls::ServerConfig, client: rustls::ClientConfig) -> Result<(String, String), String> {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let srv = tokio::spawn(async move {
            let mut s = acceptor.accept(b).await.map_err(|e| e.to_string())?;
            let g = group_name(s.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            s.write_all(b"pong").await.map_err(|e| e.to_string())?;
            Ok::<_, String>(g)
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut c = connector.connect(name, a).await.map_err(|e| e.to_string())?;
        let g = group_name(c.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
        c.write_all(b"ping").await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        let s = srv.await.unwrap()?;
        Ok((g, s))
    }

    fn classical_client(ca: &str) -> rustls::ClientConfig {
        let provider = Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
            ..aws_lc_rs::default_provider()
        });
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots_from_pem(ca).unwrap())
            .with_no_client_auth()
    }

    #[test]
    fn pq01_policies_put_the_hybrid_group_first() {
        for p in [KxPolicy::PqOnly, KxPolicy::PqPreferred] {
            assert_eq!(p.kx_groups()[0].name(), HYBRID_GROUP, "{p}");
            assert!(p.openssl_groups().starts_with(HYBRID_GROUP_NAME));
        }
        assert_eq!(KxPolicy::PqOnly.kx_groups().len(), 1);
        assert_eq!(KxPolicy::PqOnly.versions().len(), 1, "pq-only is TLS 1.3 only");
        assert_eq!("pq-only".parse::<KxPolicy>().unwrap(), KxPolicy::PqOnly);
        assert!("x25519".parse::<KxPolicy>().is_err());
    }

    #[tokio::test]
    async fn pq01_pq_only_peers_negotiate_x25519mlkem768() {
        let (ca, cert, key, _) = pki();
        let r = handshake(server_config(KxPolicy::PqOnly, &cert, &key).unwrap(), client_config(KxPolicy::PqOnly, &ca, None).unwrap()).await;
        assert_eq!(r.unwrap(), (HYBRID_GROUP_NAME.into(), HYBRID_GROUP_NAME.into()));
    }

    #[tokio::test]
    async fn pq01_pq_only_server_refuses_a_classical_client() {
        let (ca, cert, key, _) = pki();
        let r = handshake(server_config(KxPolicy::PqOnly, &cert, &key).unwrap(), classical_client(&ca)).await;
        assert!(r.is_err(), "a client without ML-KEM-768 must not get through: {r:?}");
    }

    #[tokio::test]
    async fn pq01_pq_preferred_server_uses_the_hybrid_when_offered_and_falls_back_otherwise() {
        let (ca, cert, key, _) = pki();
        let pq =
            handshake(server_config(KxPolicy::PqPreferred, &cert, &key).unwrap(), client_config(KxPolicy::PqPreferred, &ca, None).unwrap())
                .await;
        assert_eq!(pq.unwrap().1, HYBRID_GROUP_NAME);
        let old = handshake(server_config(KxPolicy::PqPreferred, &cert, &key).unwrap(), classical_client(&ca)).await;
        assert_eq!(old.unwrap().1, "X25519");
    }

    #[tokio::test]
    async fn pq01_mtls_client_certificate_is_verified_over_the_hybrid_group() {
        let (ca, cert, key, client) = pki();
        let server = mtls_server_config(KxPolicy::PqOnly, &cert, &key, &ca, true).unwrap();
        let ok = handshake(server.clone(), client_config(KxPolicy::PqOnly, &ca, Some((&client, &client))).unwrap()).await;
        assert_eq!(ok.unwrap().1, HYBRID_GROUP_NAME);
        let anon = handshake(server, client_config(KxPolicy::PqOnly, &ca, None).unwrap()).await;
        assert!(anon.is_err(), "client certificate required");
    }

    #[tokio::test]
    async fn pq01_pinned_client_accepts_only_the_pinned_leaf() {
        let (_, cert, key, _) = pki();
        let (_, other, other_key, _) = pki();
        let server = || server_config(KxPolicy::PqOnly, &cert, &key).unwrap();
        let (c, _) = handshake(server(), pinned_client_config(KxPolicy::PqOnly, &cert).unwrap()).await.unwrap();
        assert_eq!(c, HYBRID_GROUP_NAME);
        // a different certificate, even from a trusted-looking chain, is refused
        let err =
            handshake(server_config(KxPolicy::PqOnly, &other, &other_key).unwrap(), pinned_client_config(KxPolicy::PqOnly, &cert).unwrap())
                .await
                .unwrap_err();
        assert!(err.contains("certificate"), "{err}");
    }
}
