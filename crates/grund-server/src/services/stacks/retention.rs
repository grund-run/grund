use super::*;
use crate::services::volumes::reclaim::Ending;
use grund_domain::volume::Unclaim;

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
        let delete_all = stack.operation.as_ref().is_some_and(|op| op.delete_volumes);
        let ending = Ending {
            reason: Unclaim::StackDeleted,
            purge_after: deadline,
            delete_all,
        };
        for member in store::members(&mut **work.sql(), org, id).await? {
            let service = (member.service.as_str(), member.app_id);
            self.end_member(work, (org, id), service, now, ending)
                .await?;
        }
        Ok((!pruned).then_some(deadline))
    }
}

pub(super) fn revive_all(old: Option<&store::Row>, ordered: &[String], changed: &mut Vec<String>) {
    if old.is_some_and(|row| row.state.0.status == Status::Deleted) {
        changed.clear();
        changed.extend_from_slice(ordered);
    }
}
