use std::sync::Arc;

use chrono::Utc;
use clap::Parser;

use crate::state::State;

#[derive(Parser)]
struct TestConfig {
    #[command(flatten)]
    config: crate::config::ServeConfig,
}

pub async fn state(pool: sqlx::PgPool) -> anyhow::Result<State> {
    grund_store::migrate(&pool).await?;
    let mut config =
        TestConfig::try_parse_from(["test", "--database-url", "postgres://unused/test"])?.config;
    config.license_key = None;
    config.license_key_file = None;
    let secret = Arc::new(crate::secrets::SecretKey::generate());
    let events = grund_store::eventing::Log::new(pool.clone());
    let certificates =
        crate::certificates::Certificates::new(&config, pool.clone(), secret.clone());
    let hearing = Arc::new(crate::hearing::Hearing::new(
        Utc::now() - chrono::Duration::hours(1),
    ));
    let health = crate::health::registry(
        pool.clone(),
        hearing.clone(),
        None,
        false,
        &certificates,
        &config,
    );
    let entitlements = Arc::new(crate::entitlements(&config)?);
    Ok(State {
        config: Arc::new(config),
        pool,
        events: events.clone(),
        nats: None,
        secret,
        certificates,
        health,
        passwords: crate::services::passwords::Passwords::new()?,
        entitlements,
        billing: crate::services::billing::Billing::Free,
        capacity: crate::services::capacity::Capacity::None,
        deletions: crate::sagas::Deletions::new(events),
        extensions: Arc::new(Vec::new()),
        started: std::time::Instant::now(),
        wakes: crate::wakes::Wakes::default(),
        hearing,
    })
}

pub async fn replica(pool: &sqlx::PgPool) -> anyhow::Result<State> {
    let options = (*pool.connect_options()).clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .connect_with(options)
        .await?;
    state(pool).await
}
