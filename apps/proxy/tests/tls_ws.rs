//! TLS/SNI, rotation, HTTPS redirect and WebSocket continuity (PX-02, PX-03, PX-06).

mod common;

use std::time::Duration;

use common::*;
use futures::{SinkExt, StreamExt};
use rcgen::{CertificateParams, KeyPair};
use rustgate_contracts::snapshot::CertRef;
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn ca() -> (rcgen::Certificate, KeyPair) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name.push(rcgen::DnType::CommonName, "RustGate Test CA");
    let k = KeyPair::generate().unwrap();
    (p.self_signed(&k).unwrap(), k)
}

fn leaf(ca: &(rcgen::Certificate, KeyPair), host: &str) -> (String, String, String) {
    let p = CertificateParams::new(vec![host.to_string()]).unwrap();
    let k = KeyPair::generate().unwrap();
    let c = p.signed_by(&k, &ca.0, &ca.1).unwrap();
    let fp = hex::encode(Sha256::digest(c.der()));
    (c.pem(), k.serialize_pem(), fp)
}

fn tls_client(ca_pem: &str, host: &str, addr: std::net::SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .tls_info(true)
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap())
        .resolve(host, addr)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn served_fingerprint(ca_pem: &str, host: &str, addr: std::net::SocketAddr) -> (u16, String) {
    let c = tls_client(ca_pem, host, addr);
    let r = c.get(format!("https://{host}:{}/", addr.port())).send().await.unwrap();
    let der = r
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|i| i.peer_certificate().map(|d| d.to_vec()))
        .unwrap();
    (r.status().as_u16(), hex::encode(Sha256::digest(&der)))
}

#[tokio::test(flavor = "multi_thread")]
async fn px03_sni_rotation_and_https_redirect() {
    let a = backend("secure").await;
    let p = Proxy::start().await;
    let ca = ca();
    let ca_pem = ca.0.pem();
    let host = "secure.example.test";
    let cert_id = Uuid::from_u128(77);
    let (c1, k1, fp1) = leaf(&ca, host);
    assert_eq!(p.put_cert(cert_id, 1, &c1, &k1).await.status(), 200);
    // mismatched key is refused by the proxy
    let (_, k_other, _) = leaf(&ca, host);
    assert_eq!(p.put_cert(cert_id, 9, &c1, &k_other).await.status(), 422);

    let mut snap = snapshot(1, vec![route(100, host, "/", 10)], vec![pool(10, &[a.address()])]);
    snap.routes[0].certificate_id = Some(cert_id);
    snap.routes[0].force_https = true;
    snap.certificates = vec![CertRef {
        id: cert_id,
        version: 1,
        fingerprint_sha256: fp1.clone(),
        sans: vec![host.into()],
        not_after: chrono::Utc::now() + chrono::Duration::days(30),
    }];
    let r = p.activate(&snap).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    // plain HTTP redirects to HTTPS
    let r = p.get(host, "/x?y=1").await;
    assert_eq!(r.status(), 308);
    assert_eq!(r.headers()["location"], format!("https://{host}/x?y=1"));

    let (status, fp) = served_fingerprint(&ca_pem, host, p.https).await;
    assert_eq!(status, 200);
    assert_eq!(fp, fp1);

    // snapshot referencing an unstaged certificate version is rejected
    let mut bad = snap.clone();
    bad.revision = 2;
    bad.certificates[0].version = 2;
    assert_eq!(p.activate(&bad).await.status(), 422);

    // rotate: stage v2, publish revision 2; a new handshake sees the new certificate
    let (c2, k2, fp2) = leaf(&ca, host);
    assert_eq!(p.put_cert(cert_id, 2, &c2, &k2).await.status(), 200);
    let mut rotated = snap.clone();
    rotated.revision = 2;
    rotated.certificates[0].version = 2;
    rotated.certificates[0].fingerprint_sha256 = fp2.clone();
    assert_eq!(p.activate(&rotated).await.status(), 200);
    let (_, fp) = served_fingerprint(&ca_pem, host, p.https).await;
    assert_eq!(fp, fp2);
    assert_ne!(fp1, fp2);
    // private keys are stored with owner-only permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for e in std::fs::read_dir(p.dir.join("state/certs")).unwrap() {
            let mode = e.unwrap().metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn px02_websocket_survives_snapshot_swap() {
    let a = backend("ws").await;
    let b = backend("other").await;
    let p = Proxy::start().await;
    let mut r = route(100, "ws.test", "/", 10);
    r.websocket = true;
    let snap = snapshot(1, vec![r.clone()], vec![pool(10, &[a.address()])]);
    assert_eq!(p.activate(&snap).await.status(), 200);

    let req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!("ws://{}/ws", p.http)).unwrap();
    let mut req = req;
    req.headers_mut().insert("host", "ws.test".parse().unwrap());
    let (mut ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
    assert_eq!(resp.status(), 101);
    ws.send(tokio_tungstenite::tungstenite::Message::Text("one".into())).await.unwrap();
    let m = ws.next().await.unwrap().unwrap();
    assert_eq!(m.to_text().unwrap(), "echo:one");

    // publish 20 new revisions (and 5 invalid ones) while the stream stays open
    for rev in 2..22 {
        let target = if rev % 2 == 0 { b.address() } else { a.address() };
        let s = snapshot(rev, vec![r.clone()], vec![pool(10, &[target])]);
        assert_eq!(p.activate(&s).await.status(), 200);
        if rev % 4 == 0 {
            let mut bad = s.clone();
            bad.revision = rev + 1000;
            bad.routes.push(r.clone());
            assert_eq!(p.activate(&bad).await.status(), 422);
        }
    }
    ws.send(tokio_tungstenite::tungstenite::Message::Text("two".into())).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(m.to_text().unwrap(), "echo:two", "existing stream finishes on its original upstream");

    // upgrades are refused on routes without websocket enabled
    let mut plain = r.clone();
    plain.websocket = false;
    let s = snapshot(100, vec![plain], vec![pool(10, &[a.address()])]);
    assert_eq!(p.activate(&s).await.status(), 200);
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!("ws://{}/ws", p.http)).unwrap();
    req.headers_mut().insert("host", "ws.test".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(req).await.is_err());
}
