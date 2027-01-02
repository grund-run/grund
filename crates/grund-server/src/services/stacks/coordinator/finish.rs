use super::*;

impl Stacks {
    pub(super) async fn reserve(
        &self,
        work: &mut Work<'_>,
        (org, id): (Uuid, Uuid),
        (memory, cpu): (u64, u64),
    ) -> Result<(), Error> {
        sqlx::query("UPDATE grund_stacks SET reserved_memory_mib=$3,reserved_cpu_millis=$4 WHERE organisation_id=$1 AND stack_id=$2")
            .bind(org).bind(id).bind(i64::try_from(memory).context("stack memory fits bigint")?)
            .bind(i64::try_from(cpu).context("stack CPU fits bigint")?).execute(&mut **work.sql()).await?;
        Ok(())
    }

    pub(super) async fn finish_turn(
        &self,
        mut work: Work<'_>,
        turn: &Turn<'_>,
        machine: Option<Uuid>,
    ) -> Result<(), Error> {
        if !work.has_changes() {
            work.commit().await?;
            return Ok(());
        }
        let mut touched: BTreeSet<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT r.machine_id FROM grund_replicas r JOIN grund_stack_members m \
             ON m.app_id=r.app_id AND m.organisation_id=r.organisation_id WHERE m.organisation_id=$1 AND m.stack_id=$2 \
             UNION SELECT DISTINCT v.machine_id FROM grund_volumes v JOIN grund_stack_members m \
             ON m.app_id=v.app_id AND m.organisation_id=v.organisation_id WHERE m.organisation_id=$1 AND m.stack_id=$2 AND v.machine_id IS NOT NULL")
            .bind(turn.org).bind(turn.id).fetch_all(&mut **work.sql()).await?.into_iter().collect();
        touched.extend(machine);
        for machine in touched {
            self.state.agents().publish_in(work.sql(), machine).await?;
        }
        work.commit().await?;
        self.state.wakes.apps_changed();
        self.state.wakes.documents_changed();
        Ok(())
    }
}
