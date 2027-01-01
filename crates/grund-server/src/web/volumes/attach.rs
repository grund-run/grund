use grund_store::{stack_owners, stacks};
use uuid::Uuid;

use super::{ChangeForm, VolumeItem, create::manages};
use crate::{
    services::{
        volume_attachment::{self, MANAGED, Target},
        volumes::VolumesError,
    },
    state::State,
    web::pages::PageError,
};

pub struct AttachPanel {
    pub volumes: Vec<String>,
    pub services: Vec<(String, String)>,
}

impl AttachPanel {
    pub fn volume_options(&self) -> Vec<(&str, &str)> {
        self.volumes
            .iter()
            .map(|name| (name.as_str(), name.as_str()))
            .collect()
    }

    pub fn service_options(&self) -> Vec<(&str, &str)> {
        let services = self.services.iter();
        services
            .map(|(value, label)| (value.as_str(), label.as_str()))
            .collect()
    }
}

pub(super) fn unclaimed(items: &[VolumeItem]) -> Vec<String> {
    let free = items
        .iter()
        .filter(|item| matches!(item.lifecycle.as_str(), "available" | "released"));
    free.map(|item| item.name.clone()).collect()
}

async fn services(state: &State, org: Uuid) -> anyhow::Result<Vec<(String, String)>> {
    let rows = stacks::list(&state.pool, org, 100, None, None).await?;
    let ids: Vec<Uuid> = rows.iter().map(|row| row.stack_id).collect();
    let owned = stack_owners::of_stacks(&state.pool, org, &ids).await?;
    let managed = |id: Uuid| owned.iter().any(|owner| owner.stack_id == id);
    let mut services = Vec::new();
    for row in rows
        .iter()
        .filter(|row| !row.state.0.closed() && !managed(row.stack_id))
    {
        let stack = &row.state.0;
        let Some(revision) = stack.revisions.get(&stack.desired_revision) else {
            continue;
        };
        for service in revision.services.keys() {
            let name = &stack.name;
            services.push((format!("{name}/{service}"), format!("{service} in {name}")));
        }
    }
    Ok(services)
}

pub(super) async fn panel(
    state: &State,
    org: Uuid,
    role: &str,
    items: &[VolumeItem],
) -> Result<Option<AttachPanel>, PageError> {
    let volumes = unclaimed(items);
    if !manages(role) || volumes.is_empty() {
        return Ok(None);
    }
    let services = services(state, org).await?;
    Ok((!services.is_empty()).then_some(AttachPanel { volumes, services }))
}

pub(super) fn refusal(error: VolumesError) -> Result<&'static str, PageError> {
    Ok(match error {
        VolumesError::Invalid(message) if message == MANAGED => "error=managed",
        VolumesError::Invalid(message) if message == "edit the stack file" => "error=edit",
        VolumesError::Invalid(_) => "error=target",
        VolumesError::NotFound => "error=gone",
        VolumesError::Conflict => "error=changed",
        VolumesError::Claimed { .. } => "error=claimed",
        VolumesError::Internal(error) => return Err(PageError::from(error)),
        _ => "error=refused",
    })
}

pub(super) async fn apply(
    state: &State,
    actor: (Uuid, Uuid),
    role: &str,
    form: &ChangeForm,
) -> Result<&'static str, PageError> {
    if !manages(role) {
        return Ok("error=not-allowed");
    }
    let key = Uuid::now_v7().to_string();
    let volume = form.volume.as_str();
    let done = if form.change == "detach" {
        volume_attachment::detach(state, actor, volume, &key).await
    } else {
        let Some((stack, service)) = form.service.split_once('/') else {
            return Ok("error=target");
        };
        let mount = Some(form.mount.trim()).filter(|mount| !mount.is_empty());
        let path = Some(form.path.trim()).filter(|path| !path.is_empty());
        let target = Target {
            stack,
            service,
            mount: mount.unwrap_or("data"),
            path,
        };
        volume_attachment::attach(state, actor, volume, target, &key).await
    };
    match done {
        Ok(_) if form.change == "detach" => Ok("done=detached"),
        Ok(_) => Ok("done=attached"),
        Err(error) => refusal(error),
    }
}

#[cfg(test)]
mod tests;
