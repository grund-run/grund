//! Which revisions a stack keeps in its state. Events keep every revision;
//! the state keeps only the ones a decision reads, so it stays bounded
//! however often a stack is revised (grund-docs design/declarative-stacks.md,
//! "Revision retention").
//!
//! Kept are the first, desired, previous and applied revisions, the current
//! operation's two, and the newest revision showing each fact a decision asks
//! of history: a service (its app identity and latest definition), a stateful
//! or exclusive service, any volume, a secret binding and a pinned secret
//! version. So "did any revision" and "the latest revision that" answer the
//! same over the kept revisions as over all of them.

use std::collections::BTreeSet;

use super::{Revision, Stack};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Fact<'a> {
    Service(&'a str),
    Stateful(&'a str),
    Volumes,
    Bound(&'a str, &'a str),
    Pinned(&'a str, &'a str, &'a str),
}

/// Drops every revision no decision reads. Idempotent, so a state folded from
/// events and one decoded from an older, unbounded snapshot agree.
pub fn retain(stack: &mut Stack) {
    let kept = kept(stack);
    stack.revisions.retain(|number, _| kept.contains(number));
}

fn kept(stack: &Stack) -> BTreeSet<u32> {
    let mut kept: BTreeSet<u32> = [
        stack.desired_revision,
        stack.desired_revision.saturating_sub(1),
        stack.applied_revision,
    ]
    .into_iter()
    .chain(stack.revisions.keys().next().copied())
    .chain(
        stack
            .operation
            .iter()
            .flat_map(|op| [op.target_revision, op.previous_revision]),
    )
    .collect();
    let mut shown = BTreeSet::new();
    for revision in stack.revisions.values().rev() {
        let before = shown.len();
        shown.extend(facts(revision));
        if shown.len() > before {
            kept.insert(revision.number);
        }
    }
    kept
}

fn facts(revision: &Revision) -> impl Iterator<Item = Fact<'_>> {
    revision.services.iter().flat_map(|(name, service)| {
        let spec = &service.release.spec;
        let stateful = service.exclusive || !spec.volumes.is_empty();
        let pins = &service.release.secret_versions;
        [Fact::Service(name)]
            .into_iter()
            .chain(stateful.then_some(Fact::Stateful(name)))
            .chain((!spec.volumes.is_empty()).then_some(Fact::Volumes))
            .chain(spec.secrets.iter().flat_map(move |binding| {
                let pinned = pins.iter().any(|pin| pin.name == binding.secret);
                [Fact::Bound(name, &binding.env)]
                    .into_iter()
                    .chain(pinned.then_some(Fact::Pinned(name, &binding.env, &binding.secret)))
            }))
    })
}

#[derive(serde::Deserialize)]
pub(super) struct Stored {
    exists: bool,
    organisation_id: uuid::Uuid,
    name: String,
    revisions: std::collections::BTreeMap<u32, Revision>,
    desired_revision: u32,
    applied_revision: u32,
    machine_id: Option<uuid::Uuid>,
    operation: Option<super::Operation>,
    status: super::Status,
    failure: Option<String>,
    purge_after: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<Stored> for Stack {
    fn from(stored: Stored) -> Self {
        let mut stack = Stack {
            exists: stored.exists,
            organisation_id: stored.organisation_id,
            name: stored.name,
            revisions: stored.revisions,
            desired_revision: stored.desired_revision,
            applied_revision: stored.applied_revision,
            machine_id: stored.machine_id,
            operation: stored.operation,
            status: stored.status,
            failure: stored.failure,
            purge_after: stored.purge_after,
        };
        retain(&mut stack);
        stack
    }
}

#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;
