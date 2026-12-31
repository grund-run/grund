//! The key-encryption key (KEK) that wraps organisation secrets' data keys
//! (grund-docs design/org-secrets.md). It is derived from the instance's
//! secret key (`GRUND_SECRET_KEY` or `GRUND_SECRET_KEY_FILE`), the key that
//! already seals app secrets, under its own purpose, so no new key is
//! configured and the database never holds it. Each row names the KEK by a
//! fingerprint (`kek_id`), so a row sealed under another instance key fails
//! closed instead of decrypting to garbage.

use ring::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secrets::SecretKey;

/// The purpose the KEK is derived under.
pub const PURPOSE: &str = "organisation-secrets-kek";

/// The KEK and its id, a fingerprint that names it in each row it wraps.
pub struct Kek {
    pub id: String,
    pub key: LessSafeKey,
}

impl Kek {
    /// The instance's KEK.
    pub fn derived(secret: &SecretKey) -> Kek {
        Kek::from_bytes(Zeroizing::new(secret.derive(PURPOSE)))
    }

    /// The KEK made of these bytes.
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Kek {
        let digest = Sha256::new()
            .chain_update(b"grund-secrets-kek-id\n")
            .chain_update(bytes.as_ref())
            .finalize();
        let key = UnboundKey::new(&AES_256_GCM, bytes.as_ref()).expect("a 32-byte AES-256 key");
        Kek {
            id: format!("k-{}", hex::encode(&digest[..6])),
            key: LessSafeKey::new(key),
        }
    }
}

#[cfg(test)]
#[path = "secret_kek_tests.rs"]
mod tests;
