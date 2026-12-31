//! A run's secret pins: the app secret versions its release names, held in
//! grund_run_secret_pins so nothing erases them while the run can still read
//! them. Organisation pins are kept by the organisation's own store, which
//! refuses to delete a version a live release pins, so only app pins are
//! copied here.

use grund_domain::{app::SecretVersion, run::Request};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// Pins the app secrets `request`'s release names, once its inputs row is in.
pub async fn pin(
    connection: &mut PgConnection,
    request: &Request,
    run_id: Uuid,
) -> Result<(), sqlx::Error> {
    for secret in app_pins(&request.release.secret_versions) {
        sqlx::query("INSERT INTO grund_run_secret_pins(organisation_id,run_id,app_id,name,version) SELECT $1,$2,$3,$4,$5 FROM grund_run_inputs i JOIN grund_app_secrets s ON s.app_id=$3 AND s.name=$4 AND s.version=$5 WHERE i.organisation_id=$1 AND i.run_id=$2 ON CONFLICT DO NOTHING")
            .bind(request.organisation_id).bind(run_id).bind(request.app_id).bind(&secret.name).bind(secret.version as i32).execute(&mut *connection).await?;
    }
    Ok(())
}

/// Whether the run's inputs are stored and every app pin of `pins` is held.
pub async fn complete(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    run_id: Uuid,
    pins: &[SecretVersion],
) -> Result<bool, sqlx::Error> {
    let expected = app_pins(pins).count() as i64;
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM grund_run_inputs WHERE organisation_id=$1 AND run_id=$2) AND (SELECT COUNT(*) FROM grund_run_secret_pins WHERE organisation_id=$1 AND run_id=$2)=$3")
        .bind(organisation_id)
        .bind(run_id)
        .bind(expected)
        .fetch_one(executor)
        .await
}

fn app_pins(pins: &[SecretVersion]) -> impl Iterator<Item = &SecretVersion> {
    pins.iter().filter(|pin| pin.source.is_app())
}

#[cfg(test)]
#[path = "run_secret_pins_tests.rs"]
mod tests;
