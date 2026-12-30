use chrono::Utc;
use grund_domain::custom_domain::{DomainCommand, DomainName};
use grund_store::{
    domains::{self, DomainRow},
    work::Work,
};
use uuid::Uuid;

use crate::services::domains::{
    Domains, DomainsError, MAX_ADDED_PER_DAY, MAX_PER_ORGANISATION, new_token,
};

pub(super) async fn acquire(
    domains: &Domains,
    work: &mut Work<'_>,
    actor: Uuid,
    org: Uuid,
    name: &DomainName,
) -> Result<DomainRow, DomainsError> {
    if let Some(parent) = domains.reserved(name) {
        return Err(DomainsError::Reserved(parent));
    }
    let row = match domains::by_name(&mut **work.sql(), org, name.as_str()).await? {
        Some(row) => row,
        None => add(domains, work, actor, org, name).await?,
    };
    let row = domains.lock_binding(work, &row).await?;
    if row.state == "pending" {
        verify(domains, work, actor, org, name, row.domain_id).await?;
    }
    Ok(row)
}

async fn add(
    domains: &Domains,
    work: &mut Work<'_>,
    actor: Uuid,
    org: Uuid,
    name: &DomainName,
) -> Result<DomainRow, DomainsError> {
    domains.held_elsewhere(work.sql(), org, name).await?;
    if domains::count_live(&mut **work.sql(), org).await? >= MAX_PER_ORGANISATION {
        return Err(DomainsError::Limit);
    }
    if domains::added_today(&mut **work.sql(), org).await? >= MAX_ADDED_PER_DAY {
        return Err(DomainsError::DailyLimit);
    }
    let command = DomainCommand::Add {
        actor,
        organisation_id: org,
        name: name.clone(),
        token: new_token(),
        at: Utc::now(),
    };
    work.domain(Uuid::now_v7(), command).await?;
    domains::by_name(&mut **work.sql(), org, name.as_str())
        .await?
        .ok_or(DomainsError::NotFound)
}

async fn verify(
    domains: &Domains,
    work: &mut Work<'_>,
    actor: Uuid,
    org: Uuid,
    name: &DomainName,
    domain_id: Uuid,
) -> Result<(), DomainsError> {
    domains.held_elsewhere(work.sql(), org, name).await?;
    let command = DomainCommand::Verify {
        actor,
        at: Utc::now(),
    };
    work.domain(domain_id, command).await?;
    domains::record_check(&mut **work.sql(), domain_id, None).await?;
    Ok(())
}
