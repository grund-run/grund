//! Reclaims space: expired sessions, links, API tokens and rate-limit windows. Expiry is
//! enforced on every read, so a missed pass never extends anything; it only
//! leaves rows around longer.

use std::time::Duration;

use notmad::{Component, ComponentInfo, MadError};
use tokio_util::sync::CancellationToken;

use crate::{
    services::{apps::AppsState, entry::EntryState, volumes::VolumesState},
    state::State,
};

/// How often the sweeper runs.
pub const INTERVAL: Duration = Duration::from_secs(600);

/// The notmad component.
pub struct Sweeper {
    state: State,
}

impl Sweeper {
    pub fn new(state: State) -> Self {
        Self { state }
    }

    async fn pass(&self) -> Result<(u64, u64, u64, u64, u64, u64), sqlx::Error> {
        let pool = &self.state.pool;
        Ok((
            grund_store::sessions::sweep(pool).await?,
            grund_store::tokens::sweep(pool).await?,
            grund_store::throttle::sweep(pool).await?,
            grund_store::social::sweep(pool).await?,
            grund_store::api_tokens::sweep(pool).await?,
            grund_store::device_logins::sweep(pool).await?,
        ))
    }
}

impl Component for Sweeper {
    fn info(&self) -> ComponentInfo {
        "grund/sweeper".into()
    }

    async fn run(&self, cancellation: CancellationToken) -> Result<(), MadError> {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut notifications_tick = tokio::time::interval(Duration::from_secs(60));
        notifications_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = cancellation.cancelled() => return Ok(()),
                _ = notifications_tick.tick() => {
                    match grund_store::notifications::sweep(&self.state.pool).await {
                        Ok(notifications) => tracing::debug!(notifications, "notification sweep done"),
                        Err(error) => tracing::warn!(error = %error, "notification sweep failed; retrying next tick"),
                    }
                    if let Err(error) = self.state.volumes().adopt_names().await {
                        tracing::warn!(error = %error, "volume naming failed; retrying next tick");
                    }
                    if let Err(error) = self.state.entry().expire_migration_pauses().await {
                        tracing::warn!(error = %error, "migration pause expiry failed; retrying next tick");
                    }
                    let at: Result<chrono::DateTime<chrono::Utc>, _> = sqlx::query_scalar("SELECT clock_timestamp()")
                        .fetch_one(&self.state.pool).await;
                    match at {
                        Ok(at) => {
                            if let Err(error) = self.state.volumes().purge_due(at).await {
                                tracing::warn!(error = %error, "volume purge failed; retrying next tick");
                            }
                            if let Err(error) = self.state.apps().purge_due(at).await {
                                tracing::warn!(error = %error, "app purge failed; retrying next tick");
                            }
                        }
                        Err(error) => tracing::warn!(error = %error, "purge clock unavailable; retrying next tick"),
                    }
                },
                _ = tick.tick() => match self.pass().await {
                    Ok((sessions, tokens, windows, flows, api_tokens, device_logins)) => {
                        tracing::debug!(
                            sessions,
                            tokens,
                            windows,
                            flows,
                            api_tokens,
                            device_logins,
                            "sweep done"
                        );
                    }
                    Err(error) => tracing::warn!(error = %error, "sweep failed; retrying next tick"),
                },
            }
        }
    }
}
