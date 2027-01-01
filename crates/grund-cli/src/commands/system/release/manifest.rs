use std::collections::BTreeMap;

use serde::Deserialize;

use super::{Channel, Version, failure};
use crate::error::CliResult;

#[derive(Deserialize)]
pub(super) struct Advertisement {
    pub tag_name: String,
    pub draft: bool,
}

pub fn checksums(text: &str) -> CliResult<BTreeMap<String, String>> {
    let invalid = || failure("SHA256SUMS has an invalid or duplicate entry");
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let (hash, name) = line.split_once("  ").ok_or_else(invalid)?;
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || name.is_empty()
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || result.insert(name.to_owned(), hash.to_owned()).is_some()
        {
            return Err(invalid());
        }
    }
    if result.is_empty() {
        return Err(invalid());
    }
    Ok(result)
}

pub(super) fn select(advertisements: Vec<Advertisement>, channel: Channel) -> Option<String> {
    advertisements
        .into_iter()
        .filter(|release| !release.draft)
        .filter_map(|release| {
            Version::parse(&release.tag_name)
                .ok()
                .map(|version| (version, release.tag_name))
        })
        .filter(|(version, _)| channel == Channel::Alpha || version.channel() == Channel::Stable)
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, tag)| tag)
}
