use grund_store::coordinator_leases;
use tokio_util::sync::CancellationToken;

use super::*;

const RECONCILE_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

pub const LEASE_SECONDS: f64 = 120.0;

const RENEW_WITHIN_SECONDS: f64 = 90.0;

#[derive(Clone, Copy)]
pub struct Leases {
    pub holder: Uuid,
    pub ttl: f64,
    pub renew_within: f64,
}

impl Leases {
    fn new() -> Self {
        Self {
            holder: Uuid::now_v7(),
            ttl: LEASE_SECONDS,
            renew_within: RENEW_WITHIN_SECONDS,
        }
    }
}

pub struct Worker {
    state: State,
    leases: Leases,
}

impl Worker {
    pub fn new(state: State) -> Self {
        Self {
            state,
            leases: Leases::new(),
        }
    }
}

impl notmad::Component for Worker {
    fn info(&self) -> notmad::ComponentInfo {
        "grund/stacks".into()
    }

    async fn run(&self, cancellation: CancellationToken) -> Result<(), notmad::MadError> {
        let mut tick = tokio::time::interval(RECONCILE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = cancellation.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(error) = self.state.stacks().pass(self.leases).await {
                        tracing::warn!(error = %error, "stack coordinator pass failed; retrying next tick");
                    }
                }
            }
        }
        if let Err(error) = coordinator_leases::release(&self.state.pool, self.leases.holder).await
        {
            tracing::warn!(error = %error, "could not hand back the coordinator leases; they expire instead");
        }
        Ok(())
    }
}

impl Stacks {
    pub async fn pass(&self, leases: Leases) -> Result<usize, Error> {
        let pool = &self.state.pool;
        let due = coordinator_leases::due(pool, leases.holder, leases.renew_within).await?;
        if !due.is_empty() {
            coordinator_leases::claim(pool, leases.holder, &due, leases.ttl).await?;
        }
        let (mut after, mut turns) = (None, 0);
        loop {
            let rows = coordinator_leases::held_stacks(pool, leases.holder, after, 100).await?;
            let Some(last) = rows.last().copied() else {
                return Ok(turns);
            };
            after = Some(last);
            for (org, id) in rows {
                turns += 1;
                if let Err(error) = self.turn(org, id, Some(leases.holder)).await {
                    tracing::warn!(stack_id = %id, reason = error.reason(), "stack turn failed; retrying next tick");
                }
            }
        }
    }
}
