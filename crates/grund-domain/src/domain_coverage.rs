//! Parent-domain coverage (grund-docs design/declarative-stacks.md §6): a
//! declared host belongs to the organisation holding the most specific
//! verified domain that is the host itself or one of its parents.
//!
//! Verifying a parent does not create or verify children by itself; only an
//! app domain (`ConfigureAppDomain`) generates one-label addresses for its
//! apps. A declared host therefore asks this rule for its owner before the
//! service adds, verifies and binds it.

use uuid::Uuid;

use crate::custom_domain::DomainName;

/// A verified or bound domain an organisation holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub organisation_id: Uuid,
    pub name: String,
}

/// Who may bind a host, and under which verified domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coverage {
    /// The organisation verified the host or its most specific verified parent.
    Owned { domain: String },
    /// Another organisation verified a more specific domain covering the host.
    Foreign { domain: String },
    /// No organisation verified the host or a parent.
    Unverified,
}

/// The most specific claim that is `host` or one of its parents, if any.
pub fn most_specific<'a>(host: &DomainName, claims: &'a [Claim]) -> Option<&'a Claim> {
    claims
        .iter()
        .filter(|claim| host.is_within(&claim.name))
        .max_by_key(|claim| claim.name.len())
}

/// Decides whether `organisation_id` may bind `host` given every live verified claim.
pub fn decide(host: &DomainName, organisation_id: Uuid, claims: &[Claim]) -> Coverage {
    match most_specific(host, claims) {
        None => Coverage::Unverified,
        Some(claim) if claim.organisation_id == organisation_id => Coverage::Owned {
            domain: claim.name.clone(),
        },
        Some(claim) => Coverage::Foreign {
            domain: claim.name.clone(),
        },
    }
}

#[cfg(test)]
#[path = "domain_coverage_tests.rs"]
mod tests;
