use mire::Snapshot;
use sqlx::types::Json;

use super::{Batch, Failure, states::Remembered};

const MAX_TAIL: i64 = 100;

type Row = (i64, Json<serde_json::Value>);

impl Batch<'_> {
    pub(super) async fn remembered<A: Snapshot + 'static>(
        &mut self,
        stream: &str,
        head: i64,
    ) -> Result<Option<A>, Failure> {
        let states = &self.log.shared.states;
        let Some(Remembered {
            mut state,
            version,
            weight,
        }) = states.get::<A>(stream, head)
        else {
            return Ok(None);
        };
        if version == head {
            return Ok(Some(state));
        }
        if head - version > MAX_TAIL {
            return Ok(None);
        }
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT version, data FROM mire_events WHERE tenant='grund' AND stream_id=$1 \
             AND version>$2 AND version<=$3 ORDER BY version",
        )
        .bind(stream)
        .bind(version)
        .bind(head)
        .fetch_all(&mut *self.tx)
        .await?;
        if rows.len() as i64 != head - version {
            return Ok(None);
        }
        for (expected, (at, Json(data))) in (version + 1..).zip(rows) {
            if at != expected {
                return Ok(None);
            }
            state.apply(&serde_json::from_value(data)?);
        }
        let remembered = Remembered {
            state: state.clone(),
            version: head,
            weight,
        };
        self.log.shared.states.put(stream, remembered);
        Ok(Some(state))
    }
}

#[cfg(test)]
#[path = "tail_tests.rs"]
mod tests;
