use super::super::*;
use grund_domain::volume::{Claim, default_name};
use grund_store::volume_claims::Consumer;

pub(super) fn default_for(consumer: &Consumer, mount: &str) -> String {
    match (&consumer.stack_name, &consumer.service) {
        (Some(stack), Some(service)) => default_name(&[stack, service, mount]),
        _ => default_name(&[&consumer.app_name, mount]),
    }
}

pub(super) fn same_kind(row: &VolumeRow, spec: &VolumeSpec) -> Result<(), VolumesError> {
    if row.source != spec.source {
        return Err(VolumesError::SourceChanged(spec.name.clone()));
    }
    if row.size_gib != spec.size_gib.map(|size| size as i64) {
        return Err(VolumesError::Invalid(
            "a volume keeps its kind and block capacity".into(),
        ));
    }
    if matches!(row.status.as_str(), "pending_deletion" | "deleting") {
        return Err(VolumesError::Invalid(format!(
            "volume {} is being deleted; restore it or claim another name",
            row.volume_name.as_deref().unwrap_or(&row.name)
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct Member<'a> {
    pub stack_id: Uuid,
    pub stack: &'a str,
    pub service: &'a str,
}

impl Member<'_> {
    pub(super) fn consumer(self) -> Consumer {
        Consumer {
            app_name: String::new(),
            stack_id: Some(self.stack_id),
            stack_name: Some(self.stack.to_string()),
            service: Some(self.service.to_string()),
        }
    }
}

pub(super) struct Mount<'a> {
    pub(super) org: Uuid,
    pub(super) app: Uuid,
    pub(super) consumer: &'a Consumer,
    pub(super) spec: &'a VolumeSpec,
    pub(super) name: String,
}

impl Mount<'_> {
    pub(super) fn claim(&self) -> Claim {
        Claim {
            app_id: self.app,
            stack_id: self.consumer.stack_id,
            service: self.consumer.service.clone(),
            mount: self.spec.name.clone(),
            path: self.spec.path.clone(),
        }
    }
}
