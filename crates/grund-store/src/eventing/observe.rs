use std::collections::BTreeMap;

use super::{Batch, Failure, Log};

impl Log {
    pub async fn observe(&self) -> Result<Batch<'_>, Failure> {
        let store = self.native().await?;
        Ok(Batch {
            store,
            log: self,
            tx: self.pool().begin_with("BEGIN READ ONLY").await?,
            reads: BTreeMap::new(),
            changes: BTreeMap::new(),
            extra: BTreeMap::new(),
            locking: false,
        })
    }
}
