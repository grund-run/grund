use grund_store::volumes;

use crate::services::{agents::AgentsState, backups::Backups};

impl Backups {
    pub(super) async fn rename_copy_cleanups(&self) -> anyhow::Result<usize> {
        let mut tx = self.state.pool.begin().await?;
        let mut machines = volumes::rename_restored_cleanups(&mut tx).await?;
        machines.sort_unstable();
        machines.dedup();
        for machine in &machines {
            self.state.agents().publish_in(&mut tx, *machine).await?;
        }
        tx.commit().await?;
        if !machines.is_empty() {
            self.state.wakes.documents_changed();
        }
        Ok(machines.len())
    }
}
