//! AES-256-GCM sealing of the values grund stores for later use: a random
//! 12-byte nonce, then the ciphertext and tag, bound to associated data
//! that names what the value is (its owner, name and version), so a sealed
//! value moved to another row does not open.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

use crate::secrets::SecretKey;

/// The sealing key for one fixed purpose, derived from the instance's key.
pub fn key(secret: &SecretKey, purpose: &str) -> LessSafeKey {
    let key = secret.derive(purpose);
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).expect("a 32-byte AES-256 key"))
}

/// Seals `value`, bound to `aad`.
pub fn seal(key: &LessSafeKey, aad: &[u8], value: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("the system's random source");
    let mut sealed = value.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut sealed,
    )
    .expect("sealing a value within AES-GCM's limits");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    out
}

/// Opens what [`seal`] made with the same `aad`, or `None` when it was
/// made for something else or changed.
pub fn open(key: &LessSafeKey, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 12 + 16 {
        return None;
    }
    let (nonce, rest) = sealed.split_at(12);
    let mut buffer = rest.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let plain = key.open_in_place(nonce, Aad::from(aad), &mut buffer).ok()?;
    Some(plain.to_vec())
}
