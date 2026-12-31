//! What every change to an organisation's secret starts with: authorization
//! ([`authorize`]), the locks a stack deploy also takes, the secret's id and
//! the versions live releases pin; and the audit entry it ends with.

use grund_store::{
    organisation_secret_audit::{self as audit, Act},
    organisation_secret_changes as store, organisation_secrets,
    organisations::Membership,
};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::services::org_secrets::{Action, Refusal, authorize, check_name};

/// A change that found its secret, under the locks that keep a stack
/// deploy from pinning it meanwhile, with the versions live releases pin.
pub struct Held<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub secret_id: Uuid,
    pub pinned: Vec<i32>,
}

/// Authorizes a change and takes its locks, or refuses it.
pub async fn hold<'a>(
    state: &'a crate::state::State,
    membership: &Membership,
    name: &str,
) -> anyhow::Result<Result<Held<'a>, Refusal>> {
    if let Err(refusal) =
        authorize(membership, Action::Change).and_then(|()| check_name("name", name))
    {
        return Ok(Err(refusal));
    }
    let org = membership.organisation_id;
    let mut tx = state.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("grund-apps-placement:{org}"))
        .execute(&mut *tx)
        .await?;
    organisation_secrets::lock(&mut *tx, org).await?;
    let Some(secret_id) = store::secret_id(&mut *tx, org, name).await? else {
        return Ok(Err(Refusal::NotFound));
    };
    let pinned = store::pinned_versions(&mut *tx, org, name).await?;
    Ok(Ok(Held {
        tx,
        secret_id,
        pinned,
    }))
}

/// Audits one change, without a value.
pub async fn record(
    connection: &mut PgConnection,
    actor: Uuid,
    membership: &Membership,
    held_secret: Uuid,
    (action, name, detail): (&str, &str, &str),
) -> Result<(), sqlx::Error> {
    let act = Act {
        organisation_id: membership.organisation_id,
        actor,
        action,
        secret_id: held_secret,
        name,
        version: None,
        detail,
    };
    audit::record(connection, act).await
}
