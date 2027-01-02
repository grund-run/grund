use grund_store::{volume_claims::Consumer, volume_copies};
use uuid::Uuid;

use super::super::VolumesError;

pub(super) async fn admits(
    conn: &mut sqlx::PgConnection,
    (org, volume): (Uuid, Uuid),
    consumer: &Consumer,
) -> Result<(), VolumesError> {
    let lease = volume_copies::one(conn, org, volume_copies::Key::Volume(volume))
        .await
        .map_err(anyhow::Error::from)?;
    match lease {
        Some(copy) if consumer.stack_name.as_deref() != Some(copy.stack_name.as_str()) => {
            Err(VolumesError::Invalid(format!(
                "volume {} is a scratch copy for stack {} until {}; only that stack may claim it",
                copy.copy_name,
                copy.stack_name,
                copy.expires_at.format("%Y-%m-%d %H:%M UTC")
            )))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
