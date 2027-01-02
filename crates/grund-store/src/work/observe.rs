use mire::EventMetadata;
use uuid::Uuid;

use super::{Log, Work, WorkError};

impl<'a> Work<'a> {
    pub async fn observe(
        log: &'a Log,
        correlation_id: Uuid,
        actor: &str,
    ) -> Result<Self, WorkError> {
        Ok(Self {
            scope: log.observe().await?,
            metadata: EventMetadata::new()
                .with_correlation_id(correlation_id)
                .with_actor(actor),
            stack_owner: None,
        })
    }
}
