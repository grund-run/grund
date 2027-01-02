use std::time::Duration;

use chrono::{DateTime, Utc};
use grund_domain::volume::{Lease, VolumeCommand};
use grund_store::{
    volume_copies::{self, Copy, audit},
    work::{Work, WorkError},
};
use uuid::Uuid;

use super::{
    checks,
    error::{ScratchError, missing, refused},
    plan,
};
use crate::services::backups::Backups;

const AUDIT_ENTRIES: i64 = 50;

impl Backups {
    pub async fn scratch_copies(
        &self,
        org: Uuid,
    ) -> Result<(Vec<Copy>, Vec<audit::Entry>), ScratchError> {
        let copies = volume_copies::find(&self.state.pool, org, volume_copies::Key::All).await?;
        let entries = audit::entries(&self.state.pool, org, AUDIT_ENTRIES).await?;
        Ok((copies, entries))
    }

    pub async fn renew_scratch(
        &self,
        (actor, org): (Uuid, Uuid),
        name: &str,
        ttl: Duration,
    ) -> Result<Copy, ScratchError> {
        let ttl = checks::ttl(ttl)?;
        self.set_expiry((actor, org), name, ("renew", ttl)).await
    }

    pub async fn discard_scratch(
        &self,
        (actor, org): (Uuid, Uuid),
        name: &str,
    ) -> Result<Copy, ScratchError> {
        let zero = chrono::Duration::zero();
        let mut copy = self
            .set_expiry((actor, org), name, ("discard", zero))
            .await?;
        if let Err(error) = self.expire(&copy).await {
            tracing::warn!(error = %error, volume = %copy.volume_id, "scratch copy removal waits for the next pass");
        }
        copy.status = volume_copies::one(
            &self.state.pool,
            org,
            volume_copies::Key::Volume(copy.volume_id),
        )
        .await?
        .map_or_else(|| "pending_deletion".into(), |now| now.status);
        Ok(copy)
    }

    async fn set_expiry(
        &self,
        (actor, org): (Uuid, Uuid),
        name: &str,
        (action, ttl): (&str, chrono::Duration),
    ) -> Result<Copy, ScratchError> {
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), &actor.to_string()).await?;
        plan::lock(&mut work, org).await?;
        let copy = volume_copies::one(&mut **work.sql(), org, volume_copies::Key::Named(name))
            .await?
            .ok_or_else(|| missing(format!("no live scratch copy named {name}")))?;
        let at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut **work.sql())
            .await?;
        if copy.expires_at <= at {
            return Err(refused("this copy has expired and is being removed"));
        }
        let lease = Lease {
            source_volume_id: copy.source_volume_id,
            snapshot_id: copy.snapshot_id.clone(),
            stack: copy.stack_name.clone(),
            expires_at: at + ttl,
            actor,
        };
        let command = VolumeCommand::Lease { lease, at };
        work.volume(copy.volume_id, command)
            .await
            .map_err(decided)?;
        audit::record(&mut **work.sql(), (Some(actor), action), &copy, at + ttl).await?;
        work.commit().await?;
        volume_copies::one(
            &self.state.pool,
            org,
            volume_copies::Key::Volume(copy.volume_id),
        )
        .await?
        .ok_or_else(|| missing(format!("no live scratch copy named {name}")))
    }
}

fn decided(error: WorkError) -> ScratchError {
    match error {
        WorkError::Volume(refusal) => ScratchError::Invalid(refusal.to_string()),
        other => other.into(),
    }
}
