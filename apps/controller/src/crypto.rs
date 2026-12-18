//! Password hashing (Argon2id), random tokens, and encrypted secret storage.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use async_trait::async_trait;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub fn hash_password(pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Ok(Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("hash failed: {e}"))?
        .to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

/// A dummy hash so login timing does not reveal whether a user exists.
pub fn dummy_verify(pw: &str) {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let h = DUMMY.get_or_init(|| hash_password("dummy-password-for-timing").unwrap());
    let _ = verify_password(pw, h);
}

pub fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (Sha256::digest(a.as_bytes()), Sha256::digest(b.as_bytes()));
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Typed secret storage interface. Values never leave the controller except to the
/// proxy admin channel (certificate keys) or as webhook signing keys.
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn put(&self, kind: &str, plaintext: &[u8]) -> anyhow::Result<Uuid>;
    async fn get(&self, id: Uuid) -> anyhow::Result<Vec<u8>>;
}

pub struct DbSecretStore {
    pool: PgPool,
    cipher: Aes256Gcm,
    key_id: String,
}

impl DbSecretStore {
    pub fn new(pool: PgPool, key: [u8; 32]) -> Self {
        let key_id = hex::encode(&Sha256::digest(key)[..8]);
        Self {
            pool,
            cipher: Aes256Gcm::new_from_slice(&key).expect("32-byte key"),
            key_id,
        }
    }

    pub fn load_key(path: &std::path::Path) -> anyhow::Result<[u8; 32]> {
        let s = std::fs::read_to_string(path)?;
        let bytes = hex::decode(s.trim()).map_err(|_| anyhow::anyhow!("master key must be 64 hex characters"))?;
        bytes.try_into().map_err(|_| anyhow::anyhow!("master key must be 32 bytes"))
    }
}

#[async_trait]
impl SecretStore for DbSecretStore {
    async fn put(&self, kind: &str, plaintext: &[u8]) -> anyhow::Result<Uuid> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO secrets (id, kind, key_id, nonce, ciphertext) VALUES ($1,$2,$3,$4,$5)")
            .bind(id)
            .bind(kind)
            .bind(&self.key_id)
            .bind(&nonce[..])
            .bind(ct)
            .execute(&self.pool)
            .await?;
        Ok(id)
    }

    async fn get(&self, id: Uuid) -> anyhow::Result<Vec<u8>> {
        let (key_id, nonce, ct): (String, Vec<u8>, Vec<u8>) =
            sqlx::query_as("SELECT key_id, nonce, ciphertext FROM secrets WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        anyhow::ensure!(key_id == self.key_id, "secret encrypted with a different master key");
        self.cipher
            .decrypt(Nonce::from_slice(&nonce), ct.as_ref())
            .map_err(|_| anyhow::anyhow!("decryption failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_roundtrip() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn tokens_are_random() {
        assert_ne!(random_token(32), random_token(32));
        assert!(constant_time_eq("a", "a"));
        assert!(!constant_time_eq("a", "b"));
    }
}
