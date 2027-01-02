use grund_store::volume_resources::{self, Filter, OrganisationVolume};
use sqlx::PgConnection;
use uuid::Uuid;

use super::error::{ScratchError, missing};

const ACCEPTED: &str =
    "name the source by its volume name (NAME in grund volume list), or as APP/MOUNT";

pub(super) async fn resolve(
    conn: &mut PgConnection,
    org: Uuid,
    reference: &str,
) -> Result<OrganisationVolume, ScratchError> {
    let found = match reference.split_once('/') {
        None => volume_resources::organisation_volume(conn, org, reference).await?,
        Some((app, mount)) => volume_resources::organisation_volumes(conn, org, Filter::default())
            .await?
            .into_iter()
            .find(|v| v.app_name.as_deref() == Some(app) && v.row.name == mount),
    };
    found.ok_or_else(|| missing(format!("no volume named {reference}; {ACCEPTED}")))
}
