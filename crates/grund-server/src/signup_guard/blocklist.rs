//! Mail domains refused at sign-up: a bundled list of disposable providers
//! and the operator's own file (GRUND_BLOCKED_EMAIL_DOMAINS_FILE). A listed
//! domain blocks its subdomains too.

use std::{collections::HashSet, sync::OnceLock};

use super::config::{SignupGuardArgs, parse};

const BUNDLED: &str = include_str!("data/disposable_domains.txt");

fn bundled() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| parse(BUNDLED).map(str::to_ascii_lowercase).collect())
}

fn suffixes(domain: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(domain), |rest| {
        rest.split_once('.').map(|(_, parent)| parent)
    })
}

/// Whether sign-up refuses an address at `domain`.
pub fn blocks(config: &SignupGuardArgs, domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    suffixes(&domain).any(|candidate| {
        (config.block_disposable_email && bundled().contains(candidate))
            || config.blocked_email_domains.contains(candidate)
    })
}

/// The domain part of an address, after its last `@`.
pub fn domain_of(email: &str) -> &str {
    email.rsplit_once('@').map_or("", |(_, domain)| domain)
}

#[cfg(test)]
#[path = "blocklist_tests.rs"]
mod tests;
