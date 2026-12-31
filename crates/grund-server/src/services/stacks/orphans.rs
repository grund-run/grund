//! Services removed from a declaratively managed stack (grund-docs
//! design/declarative-stacks.md §5, as StatefulSet volumes are retained): a
//! stateful one stops and keeps its app and volumes, orphaned, until an owner
//! purges it or a release adds it back, which reattaches the volumes. Others
//! are deleted, recoverable for the volume delete window.

use super::*;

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
        if grund_store::stack_inventory::keeps_orphan(&mut **work.sql(), org, id, app_id).await? {
            store::gate(work.sql(), org, id, service, false, false, None).await?;
            return Ok(());
        }
        let window = Duration::from_std(self.state.config.volume_delete_window)
            .map_err(anyhow::Error::from)?;
        self.delete_child(work, org, app_id, now, now + window)
            .await
    }

    pub(super) async fn delete_member(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        (id, operation): (Uuid, Uuid),
        member: &store::Member,
        (now, deadline): (DateTime<Utc>, DateTime<Utc>),
    ) -> Result<(), Error> {
        let sql = &mut **work.sql();
        if grund_store::stack_inventory::keeps_pruned(sql, org, id, operation, member.app_id)
            .await?
        {
            store::gate(work.sql(), org, id, &member.service, false, false, None).await?;
            return Ok(());
        }
        self.delete_child(work, org, member.app_id, now, deadline)
            .await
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
            if app.deleted {
                continue;
            }
            if !app.replicas.is_empty() {
                return Err(Error::Busy);
            }
            self.delete_child(&mut work, org, member.app_id, now, now)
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
