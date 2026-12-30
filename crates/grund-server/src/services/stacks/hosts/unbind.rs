use chrono::Utc;
use grund_domain::custom_domain::DomainCommand;
use grund_store::{domains, work::Work};
use uuid::Uuid;

use super::Error;
use crate::services::domains::Domains;

pub(super) struct Target<'a> {
    pub org: Uuid,
    pub stack_id: Uuid,
    pub host: &'a str,
}

pub(super) async fn unbind(
    domains: &Domains,
    work: &mut Work<'_>,
    actor: Uuid,
    target: &Target<'_>,
) -> Result<Option<Uuid>, Error> {
    let Some(row) = domains::by_name(&mut **work.sql(), target.org, target.host).await? else {
        return Ok(None);
    };
    let Some(app_id) = row.app_id else {
        return Ok(None);
    };
    if work.load_app(app_id).await?.stack_owner != Some(target.stack_id) {
        return Ok(None);
    }
    let row = domains.lock_binding(work, &row).await.map_err(internal)?;
    domains
        .lock_apps(work, &mut [app_id])
        .await
        .map_err(internal)?;
    let command = DomainCommand::Unbind {
        actor,
        at: Utc::now(),
    };
    work.domain(row.domain_id, command).await?;
    domains::drop_certificate(work.sql(), row.domain_id).await?;
    Ok(Some(app_id))
}

fn internal(error: crate::services::domains::DomainsError) -> Error {
    Error::Internal(anyhow::anyhow!("unbinding a removed host: {error}"))
}
