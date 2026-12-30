use chrono::Utc;
use grund_domain::custom_domain::{DomainCommand, DomainName};
use grund_store::{domains, work::Work};
use uuid::Uuid;

use super::{Error, claim};
use crate::{
    services::{
        domains::{Domains, DomainsError, MAX_PER_APP},
        stacks::invalid,
    },
    state::State,
};

pub(super) struct Target<'a> {
    pub org: Uuid,
    pub stack_id: Uuid,
    pub app_id: Uuid,
    pub host: &'a str,
    pub field: String,
}

pub(super) async fn bind(
    state: &State,
    domains: &Domains,
    work: &mut Work<'_>,
    actor: Uuid,
    target: &Target<'_>,
) -> Result<Vec<Uuid>, Error> {
    let refuse = |error| refused(target, error);
    let name = DomainName::parse(target.host).map_err(|e| refuse(e.into()))?;
    let row = claim::acquire(domains, work, actor, target.org, &name)
        .await
        .map_err(refuse)?;
    if row.app_id == Some(target.app_id) {
        want_certificate(state, work, target, row.domain_id).await?;
        return Ok(Vec::new());
    }
    let mut apps = vec![target.app_id];
    if let Some(current) = row.app_id {
        require_stack_app(work, target, current).await?;
        apps.push(current);
    }
    domains.lock_apps(work, &mut apps).await.map_err(refuse)?;
    if domains::count_bound(&mut **work.sql(), target.app_id).await? >= MAX_PER_APP {
        return Err(refuse(DomainsError::AppLimit));
    }
    let command = DomainCommand::Bind {
        actor,
        app_id: target.app_id,
        at: Utc::now(),
    };
    work.domain(row.domain_id, command)
        .await
        .map_err(|error| refuse(error.into()))?;
    want_certificate(state, work, target, row.domain_id).await?;
    Ok(apps)
}

async fn require_stack_app(
    work: &mut Work<'_>,
    target: &Target<'_>,
    current: Uuid,
) -> Result<(), Error> {
    if work.load_app(current).await?.stack_owner == Some(target.stack_id) {
        return Ok(());
    }
    Err(invalid(
        &target.field,
        format!(
            "{} is bound to an app outside this stack; unbind it first",
            target.host
        ),
    ))
}

async fn want_certificate(
    state: &State,
    work: &mut Work<'_>,
    target: &Target<'_>,
    domain_id: Uuid,
) -> Result<(), Error> {
    let Some((directory, profile)) = state.certificates.ordering() else {
        return Ok(());
    };
    domains::want_certificate(
        &mut **work.sql(),
        domain_id,
        target.org,
        target.host,
        &directory,
        &profile,
    )
    .await?;
    Ok(())
}

fn refused(target: &Target<'_>, error: DomainsError) -> Error {
    match error {
        DomainsError::Internal(error) => Error::Internal(error),
        other => invalid(&target.field, format!("{}: {other}", target.host)),
    }
}
