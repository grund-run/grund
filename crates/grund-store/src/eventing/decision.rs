use std::{collections::BTreeMap, future::Future, pin::Pin};

use mire::{
    Aggregate, EventMetadata, ExpectedVersion, Snapshot,
    routing::PartitionKey,
    store::{
        ApplicationId, Decision, Fingerprint, RequestId, SendError, SendRequest, StreamId,
        StreamVersion,
    },
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Failure, Log, tenant};

#[derive(Serialize, Deserialize)]
pub(super) struct Change {
    pub key: String,
    pub category: String,
    pub base: i64,
    pub events: Vec<serde_json::Value>,
    pub metadata: EventMetadata,
}

type Encoded<'a> = Pin<Box<dyn Future<Output = Result<Decision<()>, Failure>> + Send + 'a>>;
pub(super) type Codec = for<'a> fn(&'a Log, Decision<()>, StreamId, &'a Change) -> Encoded<'a>;

impl Change {
    fn decode<A: Aggregate>(&self) -> Result<Vec<A::Event>, Failure> {
        self.events
            .iter()
            .map(|value| A::Event::deserialize(value).map_err(Failure::from))
            .collect()
    }
}

pub(super) fn plain<'a, A: Aggregate + 'static>(
    _: &'a Log,
    decision: Decision<()>,
    id: StreamId,
    c: &'a Change,
) -> Encoded<'a> {
    Box::pin(async move {
        let base = StreamVersion::from_sql(c.base).ok_or(Failure::Conflict)?;
        Ok(decision.append_expecting::<A>(id, ExpectedVersion::at(base), c.decode::<A>()?)?)
    })
}

pub(super) fn snapshot<'a, A: Snapshot + 'static>(
    log: &'a Log,
    decision: Decision<()>,
    id: StreamId,
    c: &'a Change,
) -> Encoded<'a> {
    let every = A::SNAPSHOT_FREQUENCY;
    if every == 0 || c.base as u64 / every == (c.base as u64 + c.events.len() as u64) / every {
        return plain::<A>(log, decision, id, c);
    }
    Box::pin(async move {
        let key = PartitionKey::new(&c.key)?;
        let root = log
            .native()
            .await?
            .load_snapshotted::<A>(&tenant(), &key, &id, None)
            .await?
            .root;
        if root.version.to_sql() != c.base {
            return Err(Failure::Conflict);
        }
        Ok(decision.append_snapshotted(&root, c.decode::<A>()?)?)
    })
}

pub(super) struct Part(SendRequest, Decision<()>);

impl Log {
    pub(super) async fn plan(
        &self,
        id: Uuid,
        changes: &BTreeMap<String, Change>,
        extra: &BTreeMap<&'static str, Codec>,
        recovery: bool,
    ) -> Result<Vec<Part>, Failure> {
        let mut groups: Vec<Vec<(&String, &Change)>> = Vec::new();
        for (stream, c) in changes {
            if let Some(group) = groups
                .iter_mut()
                .find(|g| g[0].1.key == c.key && g[0].1.metadata == c.metadata)
            {
                group.push((stream, c));
            } else {
                groups.push(vec![(stream, c)]);
            }
        }
        let mut parts = Vec::with_capacity(groups.len());
        for (i, group) in groups.into_iter().enumerate() {
            let first = group[0].1;
            let request = SendRequest::with_fingerprint(
                tenant(),
                ApplicationId::new("grund")?,
                PartitionKey::new(&first.key)?,
                RequestId::new(format!("work:{id}:{i}"))?,
                Fingerprint::of(&serde_json::to_vec(&group)?),
            )
            .with_metadata(first.metadata.clone());
            if recovery
                && self
                    .native()
                    .await?
                    .answer::<()>(&request)
                    .await
                    .map_err(send_failure)?
                    .is_some()
            {
                continue;
            }
            let mut decision = Decision::new();
            for (stream, c) in group {
                let codec = self
                    .codecs
                    .get(c.category.as_str())
                    .or_else(|| extra.get(c.category.as_str()))
                    .ok_or(Failure::Invalid("unknown recovery category"))?;
                decision = codec(self, decision, StreamId::new(stream)?, c).await?;
            }
            parts.push(Part(request, decision));
        }
        Ok(parts)
    }

    pub(super) async fn append(&self, parts: Vec<Part>) -> Result<(), Failure> {
        let store = self.native().await?;
        for Part(request, decision) in parts {
            store
                .commit(&request, decision)
                .await
                .map_err(send_failure)?;
        }
        Ok(())
    }
}

fn send_failure(e: SendError<()>) -> Failure {
    match e {
        SendError::Store(error) => Failure::Native(error),
        SendError::Conflict { .. } => Failure::Conflict,
        other => Failure::Pending(format!("{other:?}")),
    }
}
