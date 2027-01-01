//! Creating a volume as an organisation resource (grund-docs
//! design/volumes.md §7, decision 7): a named, unclaimed volume on one of
//! the organisation's own machines, requested under its own ID as custody,
//! then unclaimed and freed, so it is available until a declaration claims
//! it by name.

use chrono::Utc;
use grund_config::app::spec::VolumeSpec;
use grund_domain::volume::{Reclaim, Unclaim, VolumeCommand, valid_name};
use grund_store::{
    machines::MachineRow,
    volume_resources::{self, OrganisationVolume},
    volumes::{self, Receipt},
    work::Work,
};
use uuid::Uuid;

use super::{Volumes, VolumesError, holds_managed_directories, validate_spec, volume_work};

/// A volume to create: its name, where it lives and what ends its claims.
#[derive(Debug, Clone)]
pub struct NewVolume {
    pub name: String,
    pub machine: Uuid,
    /// An existing absolute host directory instead of a managed one.
    pub source: Option<String>,
    pub backup: bool,
    pub reclaim: Reclaim,
}

impl Volumes {
    /// Creates the volume `new` in `org`, available to be claimed by name.
    /// A repeated `key` with the same request answers with the same volume.
    pub async fn create_named(
        &self,
        actor: Uuid,
        org: Uuid,
        new: NewVolume,
        (key, hash): (&str, &[u8]),
    ) -> Result<OrganisationVolume, VolumesError> {
        let source = checked(&new)?;
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), &actor.to_string())
            .await
            .map_err(volume_work)?;
        let id = Uuid::now_v7();
        let receipt =
            volumes::reserve_receipt(work.sql(), org, Uuid::nil(), key, "create", hash, id)
                .await
                .map_err(anyhow::Error::from)?;
        match receipt {
            Receipt::New => {}
            Receipt::Existing(_) => return self.named(org, &new.name).await,
            Receipt::Conflict => return Err(VolumesError::Conflict),
        }
        let sql = &mut **work.sql();
        let machine = grund_store::machines::organisation_machine(sql, org, new.machine)
            .await
            .map_err(anyhow::Error::from)?;
        let machine = own_machine(machine.as_ref())?;
        let taken = volume_resources::organisation_volume(&mut **work.sql(), org, &new.name)
            .await
            .map_err(anyhow::Error::from)?;
        if taken.is_some() {
            let name = &new.name;
            return Err(VolumesError::Invalid(format!(
                "a volume named {name} already exists"
            )));
        }
        for command in commands((org, id, machine), &new, source) {
            work.volume(id, command).await.map_err(volume_work)?;
        }
        work.commit().await.map_err(volume_work)?;
        self.named(org, &new.name).await
    }
}

fn checked(new: &NewVolume) -> Result<Option<String>, VolumesError> {
    if !valid_name(&new.name) {
        return Err(VolumesError::Invalid(
            "a volume name is a lowercase DNS label of at most 63 characters".into(),
        ));
    }
    let spec = VolumeSpec {
        name: "data".into(),
        path: "/data".into(),
        source: new.source.clone(),
        ..VolumeSpec::default()
    };
    Ok(validate_spec(spec)?.source)
}

/// The name the organisation knows `machine` by.
pub fn machine_name(machine: &MachineRow) -> &str {
    machine.pool_name.as_deref().unwrap_or(&machine.name)
}

/// `machine` when it is an own machine that can hold a new volume now.
pub fn own_machine(machine: Option<&MachineRow>) -> Result<Uuid, VolumesError> {
    let machine = machine.ok_or(VolumesError::InvalidMachine)?;
    if machine.pool == "management" {
        return Err(VolumesError::Invalid(
            "volumes are created on your own machines for now; hosted volumes come from a declaration"
                .into(),
        ));
    }
    if machine.cordoned_at.is_some() || !holds_managed_directories(machine) {
        return Err(VolumesError::InvalidMachine);
    }
    Ok(machine.machine_id)
}

fn commands(
    (org, id, machine): (Uuid, Uuid, Uuid),
    new: &NewVolume,
    source: Option<String>,
) -> Vec<VolumeCommand> {
    let at = Utc::now();
    let mut commands = vec![
        VolumeCommand::Request {
            organisation_id: org,
            app_id: id,
            name: new.name.clone(),
            path: "/data".into(),
            source,
            backup: new.backup,
            size_gib: None,
            at,
        },
        VolumeCommand::Name {
            name: new.name.clone(),
            at,
        },
        VolumeCommand::Place {
            machine_id: machine,
            at,
        },
        VolumeCommand::Unclaim {
            reason: Unclaim::Detached,
            at,
        },
        VolumeCommand::Free { at },
    ];
    if new.reclaim != Reclaim::Retain {
        let reclaim = new.reclaim;
        commands.push(VolumeCommand::SetReclaim { reclaim, at });
    }
    commands
}

#[cfg(test)]
mod tests;
