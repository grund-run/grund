use super::*;

impl Stacks {
    pub(super) async fn finish_delete(
        &self,
        work: &mut Work<'_>,
        stack: &Stack,
        (id, operation): (Uuid, Uuid),
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, Error> {
        let org = stack.organisation_id;
        let window = Duration::from_std(self.state.config.volume_delete_window)
            .map_err(anyhow::Error::from)?;
        let deadline: DateTime<Utc> = sqlx::query_scalar(
            "SELECT GREATEST($3,MAX(a.purge_after),MAX(v.purge_after)) \
             FROM grund_stack_members member \
             JOIN grund_apps a ON a.organisation_id=member.organisation_id AND a.app_id=member.app_id \
             LEFT JOIN grund_volumes v ON v.organisation_id=member.organisation_id AND v.app_id=member.app_id \
             WHERE member.organisation_id=$1 AND member.stack_id=$2",
        )
        .bind(org)
        .bind(id)
        .bind(now + window)
        .fetch_one(&mut **work.sql())
        .await?;
        let pruned =
            grund_store::stack_inventory::pruned_by(&mut **work.sql(), org, id, operation).await?;
        for member in store::members(&mut **work.sql(), org, id).await? {
            self.delete_member(work, (org, id), &member, pruned, (now, deadline))
                .await?;
        }
        Ok((!pruned).then_some(deadline))
    }

    async fn delete_member(
        &self,
        work: &mut Work<'_>,
        (org, id): (Uuid, Uuid),
        member: &store::Member,
        pruned: bool,
        (now, deadline): (DateTime<Utc>, DateTime<Utc>),
    ) -> Result<(), Error> {
        if pruned
            && grund_store::stack_inventory::holds_data(&mut **work.sql(), org, member.app_id)
                .await?
        {
            store::gate(work.sql(), org, id, &member.service, false, false, None).await?;
            return Ok(());
        }
        self.delete_child(work, org, member.app_id, now, deadline)
            .await
    }
}

pub(super) fn revive_all(old: Option<&store::Row>, ordered: &[String], changed: &mut Vec<String>) {
    if old.is_some_and(|row| row.state.0.status == Status::Deleted) {
        changed.clear();
        changed.extend_from_slice(ordered);
    }
}
