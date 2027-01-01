//! Volume names (grund-docs design/volumes.md §2): unique among an
//! organisation's live volumes, and derived from a declaration when it names
//! none.

use uuid::Uuid;

#[cfg(test)]
mod tests;

/// The longest volume name: a DNS label.
pub const MAX_NAME: usize = 63;

/// Whether `name` is a valid volume name: a lowercase DNS label.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=MAX_NAME).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// The name a declaration claims when it names none: its parts joined with
/// `-` (`<stack>-<service>-<key>` or `<app>-<key>`). Longer than 63, it is
/// cut to 54 and given 8 hex characters derived from the whole name.
pub fn default_name(parts: &[&str]) -> String {
    let full = parts.join("-");
    if full.len() <= MAX_NAME {
        return full;
    }
    let digest = Uuid::new_v5(&Uuid::NAMESPACE_OID, full.as_bytes())
        .simple()
        .to_string();
    let head = full[..54].trim_end_matches('-');
    format!("{head}-{}", &digest[..8])
}
