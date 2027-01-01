//! Which volumes a release token may claim (grund-docs design/volumes.md §5):
//! a new name, a claimed or never-claimed volume, or one released by the same
//! stack or by a stack of the same Forest owner. A volume another owner
//! released needs an owner or admin, a boundary between the projects that
//! share an organisation's release token.
//! It also may not switch a retained volume to `reclaim: delete`.

use grund_config::app::spec::VolumeSpec;
use grund_domain::volume::{Reclaim, default_name};
use grund_store::volumes::VolumeRow;
use grund_store::{stack_owners, volume_claims};
use uuid::Uuid;

use super::{ReleaseError, ReleaseOwner};
use crate::{
    services::stacks::{Error, StacksState},
    state::State,
};

/// One release token's deploy of `yaml` into `org`, under `owner` when it
/// carries one.
pub struct Claimant<'a> {
    pub org: Uuid,
    pub yaml: &'a str,
    pub service: Option<&'a str>,
    pub refresh: Option<&'a str>,
    pub owner: Option<&'a ReleaseOwner>,
}

/// Refuses the deploy when it would claim a volume another owner released.
pub async fn admit(state: &State, claimant: &Claimant<'_>) -> Result<(), ReleaseError> {
    let declared = state
        .stacks()
        .declared_volumes(
            claimant.org,
            claimant.yaml,
            claimant.service,
            claimant.refresh,
        )
        .await?;
    let stack = grund_store::stacks::by_name(&state.pool, claimant.org, &declared.stack)
        .await
        .map_err(Error::from)?
        .map(|row| row.stack_id);
    for (service, mount) in &declared.mounts {
        let name = mount
            .claim
            .clone()
            .unwrap_or_else(|| default_name(&[&declared.stack, service, &mount.name]));
        let row = volume_claims::by_volume_name(&state.pool, claimant.org, &name)
            .await
            .map_err(Error::from)?;
        let Some(row) = row else {
            continue;
        };
        keeps_retain(&name, &row, mount)?;
        if row.claim_state != "released" {
            continue;
        }
        let last = row;
        if !owned(state, claimant, stack, last.stack_id).await? {
            return Err(ReleaseError::ForeignOwner(format!(
                "volume {name} was released by another owner; \
                 an owner or admin must attach it"
            )));
        }
    }
    Ok(())
}

fn keeps_retain(name: &str, row: &VolumeRow, mount: &VolumeSpec) -> Result<(), ReleaseError> {
    if mount.reclaim == Some(Reclaim::Delete) && row.reclaim == Reclaim::Retain.as_str() {
        return Err(ReleaseError::ForeignOwner(format!(
            "volume {name} is retained; an owner or admin must change its reclaim policy"
        )));
    }
    Ok(())
}

async fn owned(
    state: &State,
    claimant: &Claimant<'_>,
    stack: Option<Uuid>,
    last: Option<Uuid>,
) -> Result<bool, ReleaseError> {
    let Some(last) = last else {
        return Ok(false);
    };
    if stack == Some(last) {
        return Ok(true);
    }
    let Some(me) = claimant.owner else {
        return Ok(false);
    };
    let owner = stack_owners::get(&state.pool, claimant.org, last)
        .await
        .map_err(Error::from)?;
    Ok(owner.is_some_and(|owner| me.owns(&owner)))
}
