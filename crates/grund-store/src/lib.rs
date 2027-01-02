//! grund's PostgreSQL store.
//!
//! Grund owns business tables and the pending decision journal. Mire owns
//! event history, publication and subscription checkpoints.

pub mod account_projection;
pub mod account_removal;
pub mod accounts;
pub mod agent_updates;
pub mod agents;
pub mod api_tokens;
#[cfg(test)]
mod app_history_bench_tests;
#[cfg(test)]
mod app_history_fixture;
#[cfg(test)]
mod app_history_tests;
pub mod app_telemetry;
pub mod app_telemetry_gaps;
pub mod apps;
pub mod backup;
pub mod billing_epochs;
pub mod certificates;
pub mod coordinator_leases;
pub mod delivery;
pub mod device_logins;
pub mod doctor;
pub mod domain_claims;
pub mod domain_setup;
pub mod domains;
pub mod entry;
pub mod eventing;
pub mod machine_activity;
pub mod machine_recovery;
pub mod machines;
pub mod networks;
pub mod notifications;
pub mod organisation_secret_audit;
pub mod organisation_secret_changes;
pub mod organisation_secrets;
pub mod organisations;
pub mod outbox;
pub mod outbox_kind;
pub mod projections;
pub mod registry_credentials;
pub mod relays;
pub mod removed;
#[cfg(test)]
mod run_fixtures;
pub mod run_secret_pins;
pub mod runs;
pub mod sessions;
pub mod setup_links;
pub mod signup_requests;
pub mod social;
pub mod stack_compaction;
pub mod stack_inventory;
pub mod stack_owners;
pub mod stack_revisions;
pub mod stacks;
pub mod throttle;
pub mod tokens;
pub mod unconfirmed_cleanup;
pub mod volume_claims;
pub mod volume_copies;
pub mod volume_resources;
pub mod volumes;
pub mod work;

use anyhow::Context;
use sqlx::PgPool;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

/// Applies grund's migrations and mire's, in that order, and shrinks stack
/// rows written before revision retention (`stack_compaction`).
pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    MIGRATOR.run(pool).await.context("apply grund migrations")?;
    let shrunk = stack_compaction::compact(pool)
        .await
        .context("compact stack read-model rows")?;
    if shrunk > 0 {
        tracing::info!(
            shrunk,
            "kept only the retained revisions in stack read-model rows"
        );
    }
    eventing::Log::new(pool.clone()).prepare().await?;
    Ok(())
}
