//! Services a stack no longer runs (grund-docs design/volumes.md §3): the
//! member app is deleted, recoverable for the volume delete window, and its
//! volumes follow their reclaim policy: `retain` ones are released until a
//! release claims them again or an owner deletes them. Until the hosted
//! backend keys on custody, a member claiming a retained hosted block keeps
//! its stopped app instead.

use super::*;
use crate::services::volumes::reclaim::Ending;
use grund_domain::volume::Unclaim;

/// Whether a stack volume is an orphan: retained from a removed service and
/// kept until an owner purges it, with no purge scheduled.
pub fn orphaned(volume: &VolumeView) -> bool {
    volume.retained
        && volume.purge_after.is_none()
        && !matches!(
            volume.status.as_str(),
            "pending_deletion" | "deleting" | "deleted"
        )
}

impl Stacks {
    pub(super) async fn retire(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        id: Uuid,
        service: &str,
        app_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), Error> {
        let window = Duration::from_std(self.state.config.volume_delete_window)
            .map_err(anyhow::Error::from)?;
        let ending = Ending {
            reason: Unclaim::ServiceRemoved,
            purge_after: now + window,
            delete_all: false,
        };
        self.end_member(work, (org, id), (service, app_id), now, ending)
            .await
    }

    pub(super) async fn end_member(
        &self,
        work: &mut Work<'_>,
        (org, id): (Uuid, Uuid),
        (service, app_id): (&str, Uuid),
        now: DateTime<Utc>,
        ending: Ending,
    ) -> Result<(), Error> {
        let keep = !ending.delete_all
            && grund_store::stack_inventory::holds_hosted_block(&mut **work.sql(), org, app_id)
                .await?;
        if !keep {
            return self.delete_child(work, org, app_id, now, ending).await;
        }
        store::gate(work.sql(), org, id, service, false, false, None).await?;
        self.state
            .volumes()
            .end_claims_in(work, org, app_id, ending)
            .await
            .map_err(anyhow::Error::from)?;
        Ok(())
    }

    /// An owner's purge of the orphans of stack `name`: `service`'s, or
    /// every one when `service` is `None`. Their apps and volumes are deleted
    /// and erased by the next purge pass; purging again changes nothing.
    pub async fn purge_orphan(
        &self,
        actor: Uuid,
        org: Uuid,
        name: &str,
        service: Option<&str>,
    ) -> Result<StackView, Error> {
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), &actor.to_string()).await?;
        self.lock(&mut work, org).await?;
        let row = store::by_name(&mut **work.sql(), org, name)
            .await?
            .ok_or(Error::NotFound)?;
        let stack = work.load_stack(row.stack_id).await?;
        let members = store::members(&mut **work.sql(), org, row.stack_id).await?;
        let orphans = orphan_members(&stack, members, service)?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut **work.sql())
            .await?;
        work.allow_stack(row.stack_id);
        for member in orphans {
            let app = work.load_app(member.app_id).await?;
            self.state
                .volumes()
                .delete_released_in(&mut work, org, member.app_id, now)
                .await
                .map_err(anyhow::Error::from)?;
            if app.deleted {
                continue;
            }
            if !app.replicas.is_empty() {
                return Err(Error::Busy);
            }
            let ending = Ending {
                reason: Unclaim::ServiceRemoved,
                purge_after: now,
                delete_all: true,
            };
            self.delete_child(&mut work, org, member.app_id, now, ending)
                .await?;
        }
        work.commit().await?;
        self.state.wakes.apps_changed();
        self.state.wakes.documents_changed();
        self.get(org, name, None).await
    }
}

fn orphan_members(
    stack: &Stack,
    members: Vec<store::Member>,
    service: Option<&str>,
) -> Result<Vec<store::Member>, Error> {
    let desired = stack.revisions.get(&stack.desired_revision);
    let orphan = |name: &str| {
        stack.status == Status::Deleted
            || !desired.is_some_and(|revision| revision.services.contains_key(name))
    };
    if let Some(name) = service
        && !(orphan(name) && members.iter().any(|member| member.service == name))
    {
        return Err(invalid("service", "the stack has no such orphaned service"));
    }
    Ok(members
        .into_iter()
        .filter(|member| orphan(&member.service))
        .filter(|member| service.is_none_or(|name| member.service == name))
        .collect())
}
