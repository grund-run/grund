pub(super) fn ttl(text: &str) -> Result<u32, String> {
    let factor = match text.chars().last() {
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86400,
        _ => 0,
    };
    text[..text.len().saturating_sub(1)]
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|seconds| (60..=7 * 86400).contains(seconds))
        .ok_or_else(|| {
            "use 1m to 168h, in whole minutes, hours or days (for example 90m, 24h or 2d)".into()
        })
}
