//! Renaming, deleting and pruning an organisation's secrets. A secret a
//! live release references is neither renamed nor deleted, and a version
//! one pins is never pruned. Each change is audited, without a value.

use grund_store::{organisation_secret_changes as store, organisations::Membership};
use uuid::Uuid;

use crate::services::{
    org_secret_hold::{hold, record},
    org_secrets::{OrgSecrets, Refusal, check_name},
};

impl OrgSecrets {
    /// Gives a secret no live release references a new name.
    pub async fn rename(
        &self,
        actor: Uuid,
        membership: &Membership,
        name: &str,
        to: &str,
    ) -> anyhow::Result<Result<(), Refusal>> {
        if let Err(refusal) = check_name("new_name", to) {
            return Ok(Err(refusal));
        }
        let mut held = match hold(&self.state, membership, name).await? {
            Ok(held) if held.pinned.is_empty() => held,
            Ok(_) => return Ok(Err(Refusal::InUse)),
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !store::rename(&mut *held.tx, held.secret_id, to).await? {
            return Ok(Err(Refusal::Taken));
        }
        record(
            &mut held.tx,
            actor,
            membership,
            held.secret_id,
            ("rename", name, to),
        )
        .await?;
        held.tx.commit().await?;
        Ok(Ok(()))
    }

    /// Removes a secret no live release references, with every version.
    pub async fn delete(
        &self,
        actor: Uuid,
        membership: &Membership,
        name: &str,
    ) -> anyhow::Result<Result<(), Refusal>> {
        let mut held = match hold(&self.state, membership, name).await? {
            Ok(held) if held.pinned.is_empty() => held,
            Ok(_) => return Ok(Err(Refusal::InUse)),
            Err(refusal) => return Ok(Err(refusal)),
        };
        store::delete(&mut *held.tx, held.secret_id).await?;
        record(
            &mut held.tx,
            actor,
            membership,
            held.secret_id,
            ("delete", name, ""),
        )
        .await?;
        held.tx.commit().await?;
        Ok(Ok(()))
    }

    /// Removes the versions older than the newest `keep` that no live
    /// release pins; the versions removed, oldest first.
    pub async fn prune(
        &self,
        actor: Uuid,
        membership: &Membership,
        name: &str,
        keep: u32,
    ) -> anyhow::Result<Result<Vec<i32>, Refusal>> {
        let mut held = match hold(&self.state, membership, name).await? {
            Ok(held) => held,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let keep = i64::from(keep.max(1));
        let gone = store::prune(&mut *held.tx, held.secret_id, keep, &held.pinned).await?;
        if !gone.is_empty() {
            let detail = format!("{} versions", gone.len());
            record(
                &mut held.tx,
                actor,
                membership,
                held.secret_id,
                ("prune", name, &detail),
            )
            .await?;
        }
        held.tx.commit().await?;
        Ok(Ok(gone))
    }
}
