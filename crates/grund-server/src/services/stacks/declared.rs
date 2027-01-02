use super::*;
use crate::services::volumes::VolumesError;
use grund_config::app::spec::VolumeSpec;

/// The volume mounts a stack file declares, as its deploy would resolve
/// them: the stack's name and each service's mounts.
pub struct Declared {
    pub stack: String,
    pub mounts: Vec<(String, VolumeSpec)>,
}

impl Stacks {
    /// What `yaml` would claim if deployed into `org`, without deploying it.
    pub async fn declared_volumes(
        &self,
        org: Uuid,
        yaml: &str,
        selected: Option<&str>,
        refresh: Option<&str>,
    ) -> Result<Declared, Error> {
        let (definition, revision, _, _) = self.prepare(org, yaml, selected, refresh, None).await?;
        let mounts = revision
            .services
            .iter()
            .flat_map(|(name, service)| {
                let volumes = service.release.spec.volumes.iter();
                volumes.map(|volume| (name.clone(), volume.clone()))
            })
            .collect();
        Ok(Declared {
            stack: definition.name,
            mounts,
        })
    }
}

pub(super) fn volume_refusal(service: &str, error: VolumesError) -> Error {
    match error {
        VolumesError::Conflict => Error::Conflict,
        VolumesError::Internal(error) => Error::Internal(error),
        VolumesError::Invalid(_)
        | VolumesError::SourceChanged(_)
        | VolumesError::RestoreNotReady
        | VolumesError::Lost
        | VolumesError::Claimed { .. }
        | VolumesError::MachineChanged => {
            invalid(format!("services.{service}.volumes"), error.to_string())
        }
        other => Error::Internal(other.into()),
    }
}

impl Stacks {
    pub(super) fn require_volume_backend(&self, revision: &Revision) -> Result<(), Error> {
        let sized = |service: &Service| {
            let mut volumes = service.release.spec.volumes.iter();
            volumes.any(|volume| volume.size_gib.is_some())
        };
        if revision.services.values().any(sized) && self.state.volume_backend().is_none() {
            return Err(invalid(
                "stack.services",
                "hosted block volumes require an installed storage backend",
            ));
        }
        Ok(())
    }
}
