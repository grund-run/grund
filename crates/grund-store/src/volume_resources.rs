//! An organisation's volumes as resources (grund-docs design/volumes.md §7):
//! each live volume with its customer-facing lifecycle and the names of the
//! app, stack and service that claim it, or last claimed it when released;
//! an available volume names none.

use sqlx::{FromRow, PgExecutor};
use uuid::Uuid;

use crate::volumes::{VolumeRow, select_volumes};

#[derive(Debug, Clone, FromRow)]
pub struct OrganisationVolume {
    #[sqlx(flatten)]
    pub row: VolumeRow,
    /// `available`, `attached`, `released` or `deleting`.
    pub lifecycle: String,
    pub app_name: Option<String>,
    pub stack_name: Option<String>,
    pub claim_service: Option<String>,
}

/// Narrows [`organisation_volumes`]; `None` matches every volume.
#[derive(Debug, Clone, Copy, Default)]
pub struct Filter<'a> {
    pub lifecycle: Option<&'a str>,
    pub stack_id: Option<Uuid>,
    pub name: Option<&'a str>,
}

macro_rules! organisation_select {
    () => {
        concat!(
            "SELECT * FROM (SELECT v.*, CASE WHEN v.status IN ('pending_deletion','deleting') THEN 'deleting' \
             WHEN v.claim_state = 'claimed' THEN 'attached' WHEN v.claim_state = 'released' THEN 'released' \
             ELSE 'available' END AS lifecycle, \
             CASE WHEN v.claim_state <> 'available' THEN a.name END AS app_name, \
             CASE WHEN v.claim_state <> 'available' THEN s.name END AS stack_name, \
             CASE WHEN v.claim_state <> 'available' THEN v.service END AS claim_service, \
             CASE WHEN v.claim_state <> 'available' THEN v.stack_id END AS claim_stack_id FROM (",
            select_volumes!("WHERE organisation_id = $1 AND status <> 'deleted'"),
            ") v LEFT JOIN grund_apps a ON a.app_id = v.app_id \
             LEFT JOIN grund_stacks s ON s.organisation_id = v.organisation_id AND s.stack_id = v.stack_id) x \
             WHERE ($2::text IS NULL OR x.lifecycle = $2) AND ($3::uuid IS NULL OR x.claim_stack_id = $3) \
             AND ($4::text IS NULL OR x.volume_name = $4) \
             ORDER BY x.volume_name NULLS LAST, x.volume_id"
        )
    };
}

/// The organisation's live volumes matching `filter`, by name.
pub async fn organisation_volumes(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    filter: Filter<'_>,
) -> Result<Vec<OrganisationVolume>, sqlx::Error> {
    sqlx::query_as(organisation_select!())
        .bind(organisation_id)
        .bind(filter.lifecycle)
        .bind(filter.stack_id)
        .bind(filter.name)
        .fetch_all(executor)
        .await
}

/// The organisation's live volume named `name`.
pub async fn organisation_volume(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<OrganisationVolume>, sqlx::Error> {
    let filter = Filter {
        name: Some(name),
        ..Filter::default()
    };
    Ok(organisation_volumes(executor, organisation_id, filter)
        .await?
        .into_iter()
        .next())
}

#[cfg(test)]
mod tests;
