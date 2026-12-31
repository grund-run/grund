//! Before a restart, restore or rollback of a stack: every pinned secret
//! version must still be stored. A rollback takes the organisation's newest
//! version of each organisation pin, as an app's rollback takes its
//! secrets' newest values; the app's own pins keep their versions.

use super::*;
use crate::services::secret_sources;

/// Refuses a revision that pins a version no longer stored, after moving a
/// rollback's organisation pins to their newest versions.
pub async fn confirm(
    connection: &mut PgConnection,
    org: Uuid,
    revision: &mut Revision,
    rollback: bool,
) -> Result<(), Error> {
    for (name, service) in &mut revision.services {
        for pin in &mut service.release.secret_versions {
            if rollback && !pin.source.is_app() {
                let newest = secret_sources::fallback(&mut *connection, org, &pin.name).await?;
                pin.version = newest.map_or(pin.version, |newest| newest.version);
            }
            if secret_sources::sealed(&mut *connection, org, service.app_id, pin)
                .await?
                .is_none()
            {
                return Err(invalid(
                    format!("stack.services.{name}.secrets"),
                    "pinned secret version unavailable",
                ));
            }
        }
    }
    Ok(())
}
