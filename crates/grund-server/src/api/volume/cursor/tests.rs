use super::*;

#[test]
fn a_page_token_reads_back_only_for_its_own_volume_and_key() {
    let secret = SecretKey::generate();
    let (org, app, volume) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let snapshot = "a".repeat(64);
    let token = encode_cursor(&secret, org, app, volume, &snapshot);
    assert_eq!(
        decode_cursor(&secret, &token, org, app, volume).unwrap(),
        snapshot
    );

    assert!(decode_cursor(&secret, &token, org, app, Uuid::now_v7()).is_err());
    assert!(decode_cursor(&secret, &token, Uuid::now_v7(), app, volume).is_err());
    assert!(decode_cursor(&SecretKey::generate(), &token, org, app, volume).is_err());
    let mut tampered = token.into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();
    assert!(decode_cursor(&secret, &tampered, org, app, volume).is_err());
    assert!(decode_cursor(&secret, "not base64!", org, app, volume).is_err());
}
