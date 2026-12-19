//! ML-KEM-768 hybrid key exchange on the public HTTPS listener and on upstream TLS (PQ-02, D-020).
//!
//! Clients and the TLS backend are rustls (aws-lc-rs) peers with explicit group lists, so
//! each test proves which group the proxy's OpenSSL actually negotiated.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::*;
use rcgen::{CertificateParams, KeyPair};
use rustgate_contracts::snapshot::CertRef;
use rustgate_pqtls::KxPolicy;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const HOST: &str = "pq.example.test";

fn ca() -> (rcgen::Certificate, KeyPair) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name.push(rcgen::DnType::CommonName, "RustGate PQ Test CA");
    let k = KeyPair::generate().unwrap();
    (p.self_signed(&k).unwrap(), k)
}

fn leaf(ca: &(rcgen::Certificate, KeyPair), host: &str) -> (String, String, String) {
    let p = CertificateParams::new(vec![host.to_string()]).unwrap();
    let k = KeyPair::generate().unwrap();
    let c = p.signed_by(&k, &ca.0, &ca.1).unwrap();
    (c.pem(), k.serialize_pem(), hex::encode(Sha256::digest(c.der())))
}

/// A client that offers only classical groups, like a browser without ML-KEM support.
fn classical_client(ca_pem: &str, tls12_only: bool) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519, rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only { &[&rustls::version::TLS12] } else { rustls::ALL_VERSIONS };
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(rustgate_pqtls::roots_from_pem(ca_pem).unwrap())
        .with_no_client_auth()
}

/// Handshake, send one HTTP/1.1 request, return (negotiated group, raw response).
async fn fetch(cfg: rustls::ClientConfig, addr: SocketAddr, host: &str) -> std::io::Result<(String, String)> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await?;
    let group = rustgate_pqtls::group_name(tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
    tls.write_all(format!("GET /pq HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n").as_bytes()).await?;
    let mut out = String::new();
    tls.read_to_string(&mut out).await.ok();
    Ok((group, out))
}

async fn https_proxy(extra: &[&str], ca: &(rcgen::Certificate, KeyPair)) -> (Proxy, Backend) {
    let b = backend("pq").await;
    let p = Proxy::start_with(extra, true).await;
    let id = Uuid::from_u128(91);
    let (c, k, fp) = leaf(ca, HOST);
    assert_eq!(p.put_cert(id, 1, &c, &k).await.status(), 200);
    let mut snap = snapshot(1, vec![route(100, HOST, "/", 10)], vec![pool(10, &[b.address()])]);
    snap.routes[0].certificate_id = Some(id);
    snap.certificates = vec![CertRef {
        id,
        version: 1,
        fingerprint_sha256: fp,
        sans: vec![HOST.into()],
        not_after: chrono::Utc::now() + chrono::Duration::days(30),
    }];
    let r = p.activate(&snap).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    (p, b)
}

#[tokio::test(flavor = "multi_thread")]
async fn pq02_public_https_prefers_ml_kem_and_keeps_classical_fallback() {
    let ca = ca();
    let ca_pem = ca.0.pem();
    let (p, _b) = https_proxy(&[], &ca).await;

    let (group, reply) = fetch(rustgate_pqtls::client_config(KxPolicy::PqOnly, &ca_pem, None).unwrap(), p.https, HOST).await.unwrap();
    assert_eq!(group, "X25519MLKEM768");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");

    // a PQ-capable client offering classical groups too still gets the hybrid
    let (group, _) = fetch(rustgate_pqtls::client_config(KxPolicy::PqPreferred, &ca_pem, None).unwrap(), p.https, HOST).await.unwrap();
    assert_eq!(group, "X25519MLKEM768");

    // classical-only clients keep working (fallback), on TLS 1.3 and TLS 1.2
    let (group, reply) = fetch(classical_client(&ca_pem, false), p.https, HOST).await.unwrap();
    assert_eq!(group, "X25519");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let (group, reply) = fetch(classical_client(&ca_pem, true), p.https, HOST).await.unwrap();
    assert_eq!(group, "X25519");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");

    // the access log records the negotiated group per request
    let mut log = String::new();
    for _ in 0..50 {
        log = p.log();
        if log.matches("\"tls_group\"").count() >= 4 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(log.contains("\"tls_group\":\"X25519MLKEM768\""), "{log}");
    // OpenSSL reports the IANA spelling for the classical group
    assert!(log.contains("\"tls_group\":\"x25519\""), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pq02_pq_only_listener_refuses_classical_clients() {
    let ca = ca();
    let ca_pem = ca.0.pem();
    let (p, _b) = https_proxy(&["--tls-kx", "pq-only"], &ca).await;

    let (group, reply) = fetch(rustgate_pqtls::client_config(KxPolicy::PqOnly, &ca_pem, None).unwrap(), p.https, HOST).await.unwrap();
    assert_eq!(group, "X25519MLKEM768");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");

    assert!(fetch(classical_client(&ca_pem, false), p.https, HOST).await.is_err(), "classical TLS 1.3 client must be refused");
    assert!(fetch(classical_client(&ca_pem, true), p.https, HOST).await.is_err(), "TLS 1.2 client must be refused");
}

#[tokio::test]
async fn pq02_rejects_unknown_kx_policy() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rustgate-proxy"))
        .args(["--admin-token-file", "/nonexistent", "--tls-kx", "classical"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("pq-only"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// TLS backend that accepts only X25519MLKEM768 and answers every request with the
/// negotiated group as the body.
async fn pq_only_tls_backend(cert: &str, key: &str) -> SocketAddr {
    let cfg = rustgate_pqtls::server_config(KxPolicy::PqOnly, cert, key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let group = rustgate_pqtls::group_name(tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{group}", group.len());
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn pq02_upstream_tls_negotiates_ml_kem() {
    let ca = ca();
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(ca_file.path(), ca.0.pem()).unwrap();
    let (c, k, _) = leaf(&ca, "backend.test");
    let backend = pq_only_tls_backend(&c, &k).await;

    let p = Proxy::start_with(&["--upstream-ca", ca_file.path().to_str().unwrap()], false).await;
    let mut pl = pool(10, &[backend.to_string()]);
    pl.tls = true;
    pl.tls_server_name = Some("backend.test".into());
    let snap = snapshot(1, vec![route(100, "up.example.test", "/", 10)], vec![pl]);
    let r = p.activate(&snap).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    // the backend refuses anything but the hybrid, so a 200 proves the proxy offered it
    let r = p.get("up.example.test", "/x").await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "X25519MLKEM768");
}

/// Admin listener PKI as `scripts/gen-admin-tls.sh` makes it: CA, then a leaf for
/// 127.0.0.1/localhost. Returns (ca pem, cert path, key path) inside `dir`.
fn admin_pki(dir: &std::path::Path) -> (String, std::path::PathBuf, std::path::PathBuf) {
    let ca = ca();
    let (c, k) = leaf_with(&ca, &["127.0.0.1", "localhost"]);
    let (cp, kp) = (dir.join("admin-tls.pem"), dir.join("admin-tls.key"));
    std::fs::write(&cp, c).unwrap();
    std::fs::write(&kp, k).unwrap();
    (ca.0.pem(), cp, kp)
}

fn leaf_with(ca: &(rcgen::Certificate, KeyPair), names: &[&str]) -> (String, String) {
    let p = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    let k = KeyPair::generate().unwrap();
    let c = p.signed_by(&k, &ca.0, &ca.1).unwrap();
    (c.pem(), k.serialize_pem())
}

#[tokio::test(flavor = "multi_thread")]
async fn pq03_admin_listener_is_pq_only_tls() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca_pem, cert, key) = admin_pki(tmp.path());
    let p = Proxy::start_with(&["--admin-tls-cert", cert.to_str().unwrap(), "--admin-tls-key", key.to_str().unwrap()], false).await;

    // the controller's client: PQ-only, trusts only the admin CA
    let admin = reqwest::Client::builder()
        .no_proxy()
        .use_preconfigured_tls(rustgate_pqtls::client_config(KxPolicy::PqOnly, &ca_pem, None).unwrap())
        .build()
        .unwrap();
    let base = format!("https://{}", p.admin);
    assert_eq!(admin.get(format!("{base}/healthz")).send().await.unwrap().status(), 200);
    assert_eq!(admin.get(format!("{base}/v1/status")).send().await.unwrap().status(), 401, "token still required over TLS");
    assert_eq!(admin.get(format!("{base}/v1/status")).bearer_auth(TOKEN).send().await.unwrap().status(), 200);

    let (group, reply) =
        fetch(rustgate_pqtls::client_config(KxPolicy::PqOnly, &ca_pem, None).unwrap(), p.admin, "localhost").await.unwrap();
    assert_eq!(group, "X25519MLKEM768");
    assert!(reply.starts_with("HTTP/1.1 "), "{reply}");
    assert!(fetch(classical_client(&ca_pem, false), p.admin, "localhost").await.is_err(), "classical client must be refused");
    assert!(client().get(format!("http://{}/healthz", p.admin)).send().await.is_err(), "plain HTTP must not be served");

    // container healthcheck: TLS pinned to the listener's own certificate
    let hc = |pinned: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rustgate-proxy"))
            .args(["healthcheck", &p.admin.to_string()])
            .env("RUSTGATE_PROXY_ADMIN_TLS_CERT", pinned)
            .status()
            .unwrap()
    };
    assert!(hc(&cert).success());
    let other = tmp.path().join("other.pem");
    std::fs::write(&other, leaf_with(&ca(), &["127.0.0.1"]).0).unwrap();
    assert!(!hc(&other).success(), "a different certificate must fail the probe");
}
