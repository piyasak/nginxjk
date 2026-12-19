//! SNI certificate selection. Reads the active snapshot on every new handshake so a
//! rotated certificate is served to new connections without restart (PX-03).

use std::any::Any;
use std::ffi::{c_char, c_int, CStr};
use std::sync::Arc;

use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::tls::ext;
use pingora::tls::ssl::{NameType, SslRef};
use pingora::tls::ssl_sys;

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

    async fn handshake_complete_callback(&self, ssl: &SslRef) -> Option<Arc<dyn Any + Send + Sync>> {
        negotiated_group(ssl).map(|g| Arc::new(TlsGroup(g)) as Arc<dyn Any + Send + Sync>)
    }
}

/// Key-exchange group negotiated on a downstream TLS connection, attached to the
/// session's `SslDigest` so the access log can show whether ML-KEM-768 was used (D-020).
#[derive(Debug, Clone)]
pub struct TlsGroup(pub String);

/// `SSL_CTRL_GET_NEGOTIATED_GROUP` from OpenSSL 3.x `ssl.h`; not bound by `openssl-sys`.
const SSL_CTRL_GET_NEGOTIATED_GROUP: c_int = 134;

extern "C" {
    fn SSL_group_to_name(s: *mut ssl_sys::SSL, id: c_int) -> *const c_char;
}

/// Name of the negotiated key-exchange group (e.g. `X25519MLKEM768`), if any.
pub fn negotiated_group(ssl: &SslRef) -> Option<String> {
    use foreign_types::ForeignTypeRef;
    let p = ssl.as_ptr();
    // SAFETY: `p` is a live SSL* borrowed for this call. SSL_ctrl with
    // GET_NEGOTIATED_GROUP only reads handshake state; SSL_group_to_name returns a
    // static string or NULL, copied before return.
    unsafe {
        let id = ssl_sys::SSL_ctrl(p, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, std::ptr::null_mut());
        if id <= 0 {
            return None;
        }
        let name = SSL_group_to_name(p, id as c_int);
        if name.is_null() {
            return None;
        }
        Some(CStr::from_ptr(name).to_string_lossy().into_owned())
    }
}
