//! SNI certificate selection. Reads the active snapshot on every new handshake so a
//! rotated certificate is served to new connections without restart (PX-03).

use std::sync::Arc;

use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::tls::ext;
use pingora::tls::ssl::{NameType, SslRef};

use crate::state::ProxyState;

pub struct SniResolver {
    pub state: Arc<ProxyState>,
}

#[async_trait]
impl TlsAccept for SniResolver {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let Some(name) = ssl.servername(NameType::HOST_NAME).map(str::to_string) else {
            tracing::debug!("TLS client sent no SNI; no certificate selected");
            return;
        };
        let Some(active) = self.state.active.load_full() else {
            return;
        };
        let Some(cert) = active.cert_for(&name) else {
            tracing::debug!(sni = %name, "no certificate for SNI");
            return;
        };
        let Some(leaf) = cert.chain.first() else { return };
        if ext::ssl_use_certificate(ssl, leaf).is_err() || ext::ssl_use_private_key(ssl, &cert.key).is_err() {
            tracing::error!(sni = %name, "failed to install certificate");
            return;
        }
        for c in cert.chain.iter().skip(1) {
            let _ = ext::ssl_add_chain_cert(ssl, c);
        }
    }
}
