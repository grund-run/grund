use super::*;

fn instance(byte: u8) -> SecretKey {
    let text: String = (0..32u8).map(|i| format!("{:02x}", i ^ byte)).collect();
    SecretKey::from_hex(&text, "test").unwrap()
}

#[test]
fn the_kek_is_stable_per_instance_key_and_differs_between_keys() {
    let one = Kek::derived(&instance(0x11));
    assert_eq!(one.id, Kek::derived(&instance(0x11)).id);
    assert_ne!(one.id, Kek::derived(&instance(0x22)).id);
    assert!(one.id.starts_with("k-") && one.id.len() == 14);
}

#[test]
fn the_kek_is_not_the_app_secrets_key() {
    let secret = instance(0x33);
    assert_ne!(secret.derive(PURPOSE), secret.derive("app-secrets"));
}
