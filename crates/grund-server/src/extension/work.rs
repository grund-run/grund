//! The lifecycle component that runs extension-owned workers.

use notmad::{Component, ComponentInfo, MadError};
use tokio_util::sync::CancellationToken;

use crate::state::State;

/// Runs all extension workers under the same shutdown lifecycle as the core.
pub struct ExtensionWork(pub State);

impl Component for ExtensionWork {
    fn info(&self) -> ComponentInfo {
        "grund/extensions".into()
    }

    async fn run(&self, cancellation: CancellationToken) -> Result<(), MadError> {
        let work: Vec<_> = self
            .0
            .extensions
            .iter()
            .filter_map(|extension| extension.worker(self.0.clone(), cancellation.clone()))
            .collect();
        if work.is_empty() {
            cancellation.cancelled().await;
            return Ok(());
        }
        futures_util::future::try_join_all(work).await?;
        Ok(())
    }
}
