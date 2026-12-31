//! Envelope encryption of organisation secret versions (grund-docs
//! design/org-secrets.md): a random 256-bit data key (DEK) per version seals
//! the value with AES-256-GCM, associated data `org_id|secret_id|version`;
//! the DEK is stored only wrapped by a key-encryption key (KEK), bound to
//! the same version and the KEK's id. Plaintext DEKs and values are zeroed
//! when dropped.

use grund_store::organisation_secrets::Envelope;
use ring::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::services::{sealing, secret_kek::Kek};

/// What one version's sealing is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub organisation_id: Uuid,
    pub secret_id: Uuid,
    pub version: i32,
}

impl Binding {
    fn value_aad(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}",
            self.organisation_id, self.secret_id, self.version
        )
        .into_bytes()
    }

    fn dek_aad(&self, kek_id: &str) -> Vec<u8> {
        format!(
            "grund-secret-dek|{}|{}|{}|{kek_id}",
            self.organisation_id, self.secret_id, self.version
        )
        .into_bytes()
    }
}

fn dek_key(dek: &[u8]) -> Option<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, dek)
        .ok()
        .map(LessSafeKey::new)
}

/// Seals `value` under a fresh DEK, wrapped with `kek`.
pub fn seal(kek: &Kek, binding: Binding, value: &[u8]) -> Envelope {
    let mut dek = Zeroizing::new([0u8; 32]);
    getrandom::fill(dek.as_mut()).expect("the system's random source");
    let key = dek_key(dek.as_ref()).expect("a 32-byte data key");
    Envelope {
        kek_id: kek.id.clone(),
        wrapped_dek: sealing::seal(&kek.key, &binding.dek_aad(&kek.id), dek.as_ref()),
        ciphertext: sealing::seal(&key, &binding.value_aad(), value),
    }
}

/// Opens a version, or `None` when it is wrapped with another KEK, was
/// sealed for another binding or changed.
pub fn open(kek: &Kek, binding: Binding, envelope: &Envelope) -> Option<Zeroizing<Vec<u8>>> {
    if envelope.kek_id != kek.id {
        return None;
    }
    let aad = binding.dek_aad(&kek.id);
    let dek = Zeroizing::new(sealing::open(&kek.key, &aad, &envelope.wrapped_dek)?);
    let key = dek_key(&dek)?;
    sealing::open(&key, &binding.value_aad(), &envelope.ciphertext).map(Zeroizing::new)
}

#[cfg(test)]
#[path = "secret_envelope_tests.rs"]
mod tests;
