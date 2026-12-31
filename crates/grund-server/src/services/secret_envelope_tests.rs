use uuid::Uuid;

use super::*;
use crate::services::secret_kek::Kek;

fn kek(byte: u8) -> Kek {
    Kek::from_bytes(Zeroizing::new([byte; 32]))
}

fn binding() -> Binding {
    Binding {
        organisation_id: Uuid::now_v7(),
        secret_id: Uuid::now_v7(),
        version: 1,
    }
}

#[test]
fn a_version_opens_only_for_its_binding_and_never_holds_the_plaintext() {
    let keys = kek(1);
    let bound = binding();
    let sealed = seal(&keys, bound, b"hunter2");
    assert_eq!(sealed.kek_id, keys.id);
    assert!(!sealed.ciphertext.windows(7).any(|w| w == b"hunter2"));
    assert_eq!(
        open(&keys, bound, &sealed).as_deref().map(Vec::as_slice),
        Some(&b"hunter2"[..])
    );
    for other in [
        Binding {
            version: 2,
            ..bound
        },
        Binding {
            secret_id: Uuid::now_v7(),
            ..bound
        },
        Binding {
            organisation_id: Uuid::now_v7(),
            ..bound
        },
    ] {
        assert!(open(&keys, other, &sealed).is_none());
    }
    let mut tampered = sealed.clone();
    tampered.ciphertext[20] ^= 1;
    assert!(open(&keys, bound, &tampered).is_none());
}

#[test]
fn every_version_has_its_own_data_key() {
    let keys = kek(1);
    let bound = binding();
    let first = seal(&keys, bound, b"same");
    let second = seal(&keys, bound, b"same");
    assert_ne!(first.wrapped_dek, second.wrapped_dek);
    assert_ne!(first.ciphertext, second.ciphertext);
}

#[test]
fn a_version_wrapped_with_another_kek_does_not_open() {
    let bound = binding();
    let sealed = seal(&kek(1), bound, b"elsewhere");
    assert!(open(&kek(2), bound, &sealed).is_none());
    let relabelled = Envelope {
        kek_id: kek(2).id,
        ..sealed
    };
    assert!(open(&kek(2), bound, &relabelled).is_none());
}
