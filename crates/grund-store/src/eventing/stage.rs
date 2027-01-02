use mire::{
    Aggregate, EventData, EventMetadata,
    import::{FirstEvent, KeyMap},
    store::StreamId,
};

use super::{
    Batch, Failure,
    decision::{self, Change},
    keys,
};

impl Batch<'_> {
    pub fn stage<A: Aggregate + 'static>(
        &mut self,
        local: &str,
        base: i64,
        events: &[A::Event],
        metadata: EventMetadata,
    ) -> Result<(), Failure> {
        let Some(first) = events.first() else {
            return Ok(());
        };
        if !self.locking {
            return Err(Failure::Invalid("read-only batch"));
        }
        let category = A::stream_category();
        let stream = StreamId::for_aggregate(category, local)?;
        let (key, head) = self
            .reads
            .get(stream.as_str())
            .ok_or(Failure::Invalid("unlocked stream"))?;
        let data = events
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(change) = self.changes.get_mut(stream.as_str()) {
            if change.base + change.events.len() as i64 != base || change.metadata != metadata {
                return Err(Failure::Conflict);
            }
            change.events.extend(data);
            return Ok(());
        }
        if base != *head {
            return Err(Failure::Conflict);
        }
        let key = match key {
            Some(key) => key.clone(),
            None => keys::Grund
                .partition_key(&FirstEvent {
                    category,
                    stream_id: stream.as_str(),
                    event_type: first.event_type(),
                    data: &data[0],
                })
                .ok_or(Failure::Invalid("missing immutable stream owner"))?
                .as_str()
                .to_owned(),
        };
        if !self.log.codecs.contains_key(category) {
            self.extra.insert(category, decision::plain::<A>);
        }
        self.changes.insert(
            stream.as_str().to_owned(),
            Change {
                key,
                category: category.to_owned(),
                base,
                events: data,
                metadata,
            },
        );
        Ok(())
    }
}
