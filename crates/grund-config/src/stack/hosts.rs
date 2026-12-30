//! Declared public hostnames (grund-docs design/declarative-stacks.md §6):
//! lowercase fully qualified names, at most ten per target and unique in the stack.

use std::collections::BTreeSet;

use super::PublicTarget;
use crate::app::spec::SpecError;

/// Hostnames one public target may declare.
pub const MAX_HOSTS_PER_TARGET: usize = 10;

pub(super) const PATTERN: &str =
    "^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$";

const MAX_NAME_BYTES: usize = 253;

pub(super) fn validate(targets: &[PublicTarget]) -> Result<(), SpecError> {
    let mut seen = BTreeSet::new();
    for (index, target) in targets.iter().enumerate() {
        let field = format!("stack.public[{index}].hosts");
        if target.hosts.len() > MAX_HOSTS_PER_TARGET {
            return refuse(field, "declare at most 10 hosts per public target");
        }
        for host in &target.hosts {
            if !is_hostname(host) {
                return refuse(
                    field,
                    format!("{host} is not a lowercase fully qualified hostname"),
                );
            }
            if !seen.insert(host.as_str()) {
                return refuse(field, format!("{host} is declared more than once"));
            }
        }
    }
    Ok(())
}

/// Whether `host` is a lowercase name of at least two labels with an alphabetic or punycode TLD.
pub fn is_hostname(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= MAX_NAME_BYTES
        && labels.len() >= 2
        && labels.iter().all(|label| label_ok(label))
        && labels.last().is_some_and(|tld| tld_ok(tld))
}

fn label_ok(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn tld_ok(tld: &str) -> bool {
    tld.starts_with("xn--") || (tld.len() >= 2 && tld.bytes().all(|byte| byte.is_ascii_lowercase()))
}

fn refuse(field: String, problem: impl Into<String>) -> Result<(), SpecError> {
    Err(SpecError {
        field,
        problem: problem.into(),
    })
}

#[cfg(test)]
#[path = "hosts_tests.rs"]
mod tests;
