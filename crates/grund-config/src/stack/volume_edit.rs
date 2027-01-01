//! Adding or removing one service's volume claim in a stored stack file as a
//! text edit, keeping every comment and the order of everything else
//! (grund-docs design/volumes.md, decision 6). The edit is kept only when
//! re-parsing shows that this one declaration is all that changed.

use super::{Definition, parse};
use crate::app::file::FileVolume;

/// Why a stack file was not edited.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("the stack has no service {0}")]
    NoService(String),
    #[error("service {service} already mounts {mount}")]
    MountTaken { service: String, mount: String },
    #[error("service {service} mounts no volume {mount}")]
    NoMount { service: String, mount: String },
    #[error("edit the stack file")]
    Unsupported,
}

/// Where a claim is declared: its service and mount key.
#[derive(Debug, Clone, Copy)]
pub struct Mount<'a> {
    pub service: &'a str,
    pub mount: &'a str,
}

/// `yaml` with `mount` claiming the existing volume `volume` at `path`. A
/// template service mounts it at the template's own path instead.
pub fn attach(yaml: &str, at: Mount<'_>, volume: &str, path: &str) -> Result<String, EditError> {
    let before = parse(yaml).map_err(|_| EditError::Unsupported)?;
    let service = before.services.get(at.service);
    let service = service.ok_or_else(|| EditError::NoService(at.service.into()))?;
    if service.app.volumes.contains_key(at.mount) {
        let (service, mount) = (at.service.into(), at.mount.into());
        return Err(EditError::MountTaken { service, mount });
    }
    let path = if service.template.is_some() { "" } else { path };
    let claim = FileVolume {
        path: path.into(),
        source: None,
        size_gib: None,
        backup: None,
        name: Some(volume.into()),
        existing: true,
        reclaim: None,
    };
    let mut expected = before.clone();
    let volumes = &mut expected.services[at.service].app.volumes;
    volumes.insert(at.mount.into(), claim);
    let lines: Vec<&str> = yaml.lines().collect();
    let block = lines::service(&lines, at.service).ok_or(EditError::Unsupported)?;
    let mut fields = vec![("name", scalar(volume)), ("existing", "true".into())];
    if !path.is_empty() {
        fields.insert(0, ("path", scalar(path)));
    }
    let edited = lines::insert(&lines, block, at.mount, &fields);
    checked(edited.ok_or(EditError::Unsupported)?, &expected)
}

/// `yaml` without the claim declared at `at`.
pub fn detach(yaml: &str, at: Mount<'_>) -> Result<String, EditError> {
    let before = parse(yaml).map_err(|_| EditError::Unsupported)?;
    let service = before.services.get(at.service);
    let service = service.ok_or_else(|| EditError::NoService(at.service.into()))?;
    if !service.app.volumes.contains_key(at.mount) {
        let (service, mount) = (at.service.into(), at.mount.into());
        return Err(EditError::NoMount { service, mount });
    }
    let mut expected = before.clone();
    let volumes = &mut expected.services[at.service].app.volumes;
    volumes.shift_remove(at.mount);
    let lines: Vec<&str> = yaml.lines().collect();
    let block = lines::service(&lines, at.service).ok_or(EditError::Unsupported)?;
    let edited = lines::remove(&lines, block, at.mount);
    checked(edited.ok_or(EditError::Unsupported)?, &expected)
}

fn checked(edited: String, expected: &Definition) -> Result<String, EditError> {
    match parse(&edited) {
        Ok(after) if after == *expected => Ok(edited),
        _ => Err(EditError::Unsupported),
    }
}

fn scalar(value: &str) -> String {
    crate::yaml::to_string(&value).trim_end().to_owned()
}

mod lines;

#[cfg(test)]
mod tests;
