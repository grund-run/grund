use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use connectrpc::ConnectError;
use ring::hmac;
use uuid::Uuid;

use crate::secrets::SecretKey;

fn cursor_key(secret: &SecretKey) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &secret.derive("volume-page-token"))
}
pub(super) fn encode_cursor(
    secret: &SecretKey,
    org: Uuid,
    app: Uuid,
    volume: Uuid,
    snapshot: &str,
) -> String {
    let mut payload = Vec::with_capacity(16 * 3 + snapshot.len() + 32);
    payload.extend_from_slice(org.as_bytes());
    payload.extend_from_slice(app.as_bytes());
    payload.extend_from_slice(volume.as_bytes());
    payload.extend_from_slice(snapshot.as_bytes());
    payload.extend_from_slice(hmac::sign(&cursor_key(secret), &payload).as_ref());
    URL_SAFE_NO_PAD.encode(payload)
}
pub(super) fn decode_cursor(
    secret: &SecretKey,
    token: &str,
    org: Uuid,
    app: Uuid,
    volume: Uuid,
) -> Result<String, ConnectError> {
    let bad = || ConnectError::invalid_argument("invalid page token");
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| bad())?;
    if bytes.len() != 16 * 3 + 64 + 32
        || bytes[..16] != *org.as_bytes()
        || bytes[16..32] != *app.as_bytes()
        || bytes[32..48] != *volume.as_bytes()
    {
        return Err(bad());
    }
    hmac::verify(&cursor_key(secret), &bytes[..112], &bytes[112..]).map_err(|_| bad())?;
    std::str::from_utf8(&bytes[48..112])
        .map(str::to_owned)
        .map_err(|_| bad())
}

#[cfg(test)]
mod tests;
