//! Removes sign-ups that never confirmed their address once
//! GRUND_UNVERIFIED_ACCOUNT_TTL has passed: the account and its personal
//! organisation end with `Removed` events, the plain rows go, and the
//! username is free again. Runs at start and every ten minutes, and only
//! for sign-ups registered since its first pass recorded that it is active:
//! the backlog from before goes through `grund account-admin prune`.
//! Sign-up requests no admin decided on within the same TTL are removed
//! too (grund-docs design/signup-protection.md §8).

use std::time::Duration;

use grund_domain::removal::Removal;
use grund_store::{account_removal, signup_requests, unconfirmed_cleanup};
use notmad::{Component, ComponentInfo, MadError};
use tokio_util::sync::CancellationToken;

use crate::{services::account_removal::Remover, state::State};

/// How often the reaper looks.
pub const INTERVAL: Duration = Duration::from_secs(600);
/// The most accounts one pass removes.
pub const BATCH: i64 = 100;

/// The notmad component.
pub struct Reaper {
    ttl_hours: u32,
    remover: Remover,
}

impl Reaper {
    pub fn new(state: State) -> Self {
        Self {
            ttl_hours: state.config.signup_guard.unverified_account_ttl,
            remover: Remover::new(state.pool.clone(), &state.config.billing),
        }
    }

    /// One pass: how many sign-ups it removed.
    pub async fn pass(&self) -> anyhow::Result<usize> {
        if self.ttl_hours == 0 {
            return Ok(0);
        }
        let pool = self.remover.pool();
        let (since, first) = unconfirmed_cleanup::activate(pool).await?;
        if first {
            tracing::info!(%since, "unconfirmed sign-up removal is active from now; older sign-ups stay until `grund account-admin prune` removes them");
        }
        let mut removed = 0;
        let found = account_removal::unconfirmed(pool, self.ttl_hours, Some(since), BATCH).await?;
        for candidate in found {
            removed += usize::from(self.decide(&candidate, Removal::Unconfirmed).await);
        }
        for candidate in signup_requests::expired(pool, self.ttl_hours, BATCH).await? {
            removed += usize::from(self.decide(&candidate, Removal::Expired).await);
        }
        Ok(removed)
    }
}

impl Reaper {
    async fn decide(&self, candidate: &account_removal::Candidate, reason: Removal) -> bool {
        let (account_id, username) = (candidate.account_id, &candidate.username);
        match self.remover.remove(candidate, reason).await {
            Ok(removed) => {
                if !removed {
                    tracing::info!(%account_id, username, ?reason, "kept a sign-up: it changed since it was found");
                }
                removed
            }
            Err(error) => {
                tracing::warn!(%account_id, username, error = %error, ?reason, "could not remove a sign-up; retrying next pass");
                false
            }
        }
    }
}

impl Component for Reaper {
    fn info(&self) -> ComponentInfo {
        "grund/unverified-reaper".into()
    }

    async fn run(&self, cancellation: CancellationToken) -> Result<(), MadError> {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = cancellation.cancelled() => return Ok(()),
                _ = tick.tick() => match self.pass().await {
                    Ok(0) => tracing::debug!("unconfirmed sign-up pass removed none"),
                    Ok(removed) => tracing::info!(removed, "unconfirmed sign-up pass done"),
                    Err(error) => tracing::warn!(error = %error, "unconfirmed sign-up pass failed; retrying next tick"),
                },
            }
        }
    }
}
