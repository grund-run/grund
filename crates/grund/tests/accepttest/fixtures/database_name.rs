use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SWEEP_AFTER: Duration = Duration::from_secs(60 * 60);

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

pub fn fresh_name(prefix: &str, now: u64, hex: &str) -> String {
    format!("{prefix}_accept_{now}_{hex}")
}

pub fn age(prefix: &str, name: &str, now: u64) -> Option<Duration> {
    let rest = name.strip_prefix(prefix)?.strip_prefix("_accept_")?;
    let (created, hex) = rest.split_once('_')?;
    let digits = !created.is_empty() && created.bytes().all(|b| b.is_ascii_digit());
    let lower_hex = !hex.is_empty() && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !digits || !lower_hex {
        return None;
    }
    let created: u64 = created.parse().ok()?;
    Some(Duration::from_secs(now.saturating_sub(created)))
}

pub fn sweepable(prefix: &str, name: &str, now: u64) -> bool {
    age(prefix, name, now).is_some_and(|age| age >= SWEEP_AFTER)
}
