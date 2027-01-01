//! Deleting an app or a stack. By default each of its volumes follows its
//! reclaim policy: retained volumes are released, the rest start their
//! deletion window. An owner's explicit `--delete-volumes` deletes them all.

use std::future::Future;

use grund_domain::stack::Kind;
use uuid::Uuid;

use crate::services::stacks::{self, StackView, Stacks};

/// What deleting an app names.
pub struct AppDeletion<'a> {
    pub actor: Uuid,
    pub organisation_id: Uuid,
    pub name: &'a str,
    pub confirm_volume_count: Option<u32>,
}

/// What deleting a stack names; `request_key` makes a retry idempotent.
pub struct StackDeletion<'a> {
    pub actor: Uuid,
    pub org: Uuid,
    pub name: &'a str,
    pub expected: Option<i64>,
    pub request_key: &'a str,
}

pub trait Deletion: Sync {
    type Target<'a>: Send;
    type Done;
    type Error;

    /// Deletes `target`; with `delete_volumes` every volume is deleted
    /// whatever its reclaim policy.
    fn delete_with(
        &self,
        target: Self::Target<'_>,
        delete_volumes: bool,
    ) -> impl Future<Output = Result<Self::Done, Self::Error>> + Send;

    /// Deletes `target`, its volumes following their reclaim policy.
    fn delete(
        &self,
        target: Self::Target<'_>,
    ) -> impl Future<Output = Result<Self::Done, Self::Error>> + Send {
        self.delete_with(target, false)
    }
}

#[cfg(test)]
mod tests;

impl Deletion for Stacks {
    type Target<'a> = StackDeletion<'a>;
    type Done = StackView;
    type Error = stacks::Error;

    async fn delete_with(
        &self,
        target: Self::Target<'_>,
        delete_volumes: bool,
    ) -> Result<StackView, stacks::Error> {
        let StackDeletion {
            actor,
            org,
            name,
            expected,
            request_key,
        } = target;
        self.start(
            actor,
            org,
            name,
            Kind::Delete,
            None,
            None,
            expected,
            (request_key, delete_volumes),
        )
        .await
    }
}
