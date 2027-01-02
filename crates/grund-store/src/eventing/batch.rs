use std::collections::BTreeMap;

use mire::{
    Aggregate, Snapshot,
    routing::PartitionKey,
    store::{EventStore, StreamId},
};
use sqlx::{Postgres, Transaction};

use super::{
    Failure, Loaded, Log,
    decision::{Change, Codec},
    lock_stream,
    states::Remembered,
    tenant,
};

pub struct Batch<'a> {
    pub(super) log: &'a Log,
    pub(super) store: &'a EventStore,
    pub(super) tx: Transaction<'static, Postgres>,
    pub(super) reads: BTreeMap<String, (Option<String>, i64)>,
    pub(super) changes: BTreeMap<String, Change>,
    pub(super) extra: BTreeMap<&'static str, Codec>,
    pub(super) locking: bool,
}

impl Batch<'_> {
    pub fn sql(&mut self) -> &mut Transaction<'static, Postgres> {
        &mut self.tx
    }
    pub fn has_changes(&self) -> bool {
        !self.changes.is_empty()
    }

    pub(super) async fn route(&mut self, id: &StreamId) -> Result<Option<PartitionKey>, Failure> {
        if !self.reads.contains_key(id.as_str()) {
            if self.locking {
                lock_stream(&mut self.tx, id.as_str()).await?;
            }
            let row:Option<(String,i64)>=sqlx::query_as("SELECT partition_key,version FROM mire_streams WHERE tenant='grund' AND stream_id=$1")
                .bind(id.as_str()).fetch_optional(&mut *self.tx).await?;
            self.reads.insert(
                id.as_str().to_owned(),
                row.map_or((None, 0), |(key, v)| (Some(key), v)),
            );
        }
        Ok(self.reads[id.as_str()]
            .0
            .as_deref()
            .map(PartitionKey::new)
            .transpose()?)
    }

    pub(super) fn overlay<A: Aggregate>(
        &self,
        id: &StreamId,
        mut state: A,
        mut version: i64,
    ) -> Result<Loaded<A>, Failure> {
        if self.reads[id.as_str()].1 != version {
            return Err(Failure::Conflict);
        }
        if let Some(change) = self.changes.get(id.as_str()) {
            for event in &change.events {
                state.apply(&serde::Deserialize::deserialize(event)?);
                version += 1;
            }
        }
        Ok(Loaded { state, version })
    }

    pub async fn load<A: Aggregate + 'static>(
        &mut self,
        local: &str,
    ) -> Result<Loaded<A>, Failure> {
        let id = StreamId::for_aggregate(A::stream_category(), local)?;
        let Some(key) = self.route(&id).await? else {
            return self.overlay(&id, A::default(), 0);
        };
        let root = Box::pin(self.store.load::<A>(&tenant(), &key, &id, None))
            .await?
            .root;
        self.overlay(&id, root.state, root.version.to_sql())
    }

    pub async fn load_snapshotted<A: Snapshot + 'static>(
        &mut self,
        local: &str,
    ) -> Result<Loaded<A>, Failure> {
        let id = StreamId::for_aggregate(A::stream_category(), local)?;
        let Some(key) = self.route(&id).await? else {
            return self.overlay(&id, A::default(), 0);
        };
        let head = self.reads[id.as_str()].1;
        if let Some(state) = self.remembered::<A>(id.as_str(), head).await? {
            return self.overlay(&id, state, head);
        }
        let root = Box::pin(self.store.load_snapshotted::<A>(&tenant(), &key, &id, None))
            .await?
            .root;
        let version = root.version.to_sql();
        let weight = serde_json::to_vec(&root.state).map_or(usize::MAX, |json| json.len());
        let state = root.state.clone();
        let remembered = Remembered {
            state,
            version,
            weight,
        };
        self.log.shared.states.put(id.as_str(), remembered);
        self.overlay(&id, root.state, version)
    }

    pub async fn commit(self) -> Result<(), Failure> {
        if self.changes.is_empty() {
            self.tx.commit().await?;
            return Ok(());
        }
        Box::pin(self.persist()).await
    }
}
