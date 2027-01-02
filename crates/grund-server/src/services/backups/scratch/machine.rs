use sqlx::{PgConnection, types::Json};
use uuid::Uuid;

use super::error::{ScratchError, refused};

const GIB: f64 = (1u64 << 30) as f64;
const SPARE_BYTES: u64 = 1 << 30;

#[derive(Debug, Default, sqlx::FromRow)]
pub(super) struct Presence {
    agent_version: Option<String>,
    capabilities: Option<Json<serde_json::Value>>,
}

pub(super) async fn presence(
    conn: &mut PgConnection,
    machine: Uuid,
) -> Result<Presence, ScratchError> {
    let found = sqlx::query_as(
        "SELECT agent_version, capabilities FROM grund_machine_presence WHERE machine_id = $1",
    )
    .bind(machine)
    .fetch_optional(conn)
    .await?;
    Ok(found.unwrap_or_default())
}

impl Presence {
    fn value(&self, path: &str) -> Option<&serde_json::Value> {
        self.capabilities.as_ref()?.0.pointer(path)
    }

    fn agent(&self) -> String {
        let version = self
            .agent_version
            .as_deref()
            .unwrap_or("of unknown version");
        match self.value("/usage/agent_revision").and_then(|v| v.as_str()) {
            Some(revision) if !revision.is_empty() => format!("{version} ({revision})"),
            _ => version.to_owned(),
        }
    }

    fn free_bytes(&self) -> Option<u64> {
        let total = self.value("/usage/disk_total_bytes")?.as_u64()?;
        let used = self.value("/usage/disk_used_bytes")?.as_u64()?;
        Some(total.saturating_sub(used))
    }

    pub(super) fn check(&self, estimate: Option<i64>) -> Result<(), ScratchError> {
        if self.value("/volume_copies").and_then(|v| v.as_bool()) != Some(true) {
            return Err(refused(format!(
                "the source's machine runs grund agent {}, which cannot hold scratch copies; update its agent, then restore again",
                self.agent()
            )));
        }
        let (Some(free), Some(need)) = (self.free_bytes(), estimate) else {
            return Ok(());
        };
        let need = u64::try_from(need).unwrap_or(0);
        if free < need.saturating_add(need / 10).saturating_add(SPARE_BYTES) {
            return Err(refused(format!(
                "the copy needs about {:.1} GiB (the source's last measured size, plus 10% and 1 GiB to spare) and the source's machine has {:.1} GiB free; free space there first",
                (need + need / 10 + SPARE_BYTES) as f64 / GIB,
                free as f64 / GIB
            )));
        }
        Ok(())
    }
}
