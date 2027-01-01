use axum::{Form, extract::State as AxumState};
use grund_domain::volume::Reclaim;
use grund_store::machines::{MachineRow, organisation_machines};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    services::{
        VolumesState,
        volumes::{
            VolumesError,
            creation::{NewVolume, machine_name, own_machine},
        },
    },
    state::State,
    web::{
        orgs::Member,
        pages::{PageError, PageResult, forged, redirect},
    },
};

pub struct CreatePanel {
    pub machines: Vec<(String, String)>,
    pub key: String,
}

impl CreatePanel {
    pub fn options(&self) -> Vec<(&str, &str)> {
        let machines = self.machines.iter();
        machines
            .map(|(id, name)| (id.as_str(), name.as_str()))
            .collect()
    }
}

pub(super) fn manages(role: &str) -> bool {
    matches!(role, "owner" | "admin")
}

pub(super) fn machines(rows: &[MachineRow]) -> Vec<(String, String)> {
    let own = rows.iter().filter(|row| own_machine(Some(row)).is_ok());
    let option = |row: &MachineRow| (row.machine_id.to_string(), machine_name(row).to_owned());
    own.map(option).collect()
}

pub(super) async fn panel(
    state: &State,
    org: Uuid,
    role: &str,
) -> Result<Option<CreatePanel>, PageError> {
    if !manages(role) {
        return Ok(None);
    }
    let rows = organisation_machines(&state.pool, org)
        .await
        .map_err(anyhow::Error::from)?;
    let key = Uuid::now_v7().to_string();
    Ok(Some(CreatePanel {
        machines: machines(&rows),
        key,
    }))
}

#[derive(Deserialize)]
pub struct CreateForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    machine: String,
    #[serde(default)]
    reclaim: String,
    #[serde(default)]
    backup: Option<String>,
}

pub(super) fn new_volume(form: &CreateForm) -> Option<NewVolume> {
    let reclaim = match form.reclaim.as_str() {
        "" | "retain" => Reclaim::Retain,
        "delete" => Reclaim::Delete,
        _ => return None,
    };
    Some(NewVolume {
        name: form.name.trim().to_owned(),
        machine: Uuid::parse_str(&form.machine).ok()?,
        source: None,
        backup: form.backup.is_some(),
        reclaim,
    })
}

fn outcome<T>(created: Result<T, VolumesError>) -> Result<&'static str, PageError> {
    Ok(match created {
        Ok(_) => "done=created",
        Err(VolumesError::InvalidMachine) => "error=machine",
        Err(VolumesError::Invalid(_)) => "error=name",
        Err(VolumesError::Conflict) => "error=resubmitted",
        Err(VolumesError::Internal(error)) => return Err(PageError::from(error)),
        Err(_) => "error=refused",
    })
}

pub async fn create(
    AxumState(state): AxumState<State>,
    member: Member,
    Form(form): Form<CreateForm>,
) -> PageResult {
    if !member.browser.form_is_genuine(&form.csrf) {
        return forged(&state, &member.browser);
    }
    let Member {
        session,
        membership,
        ..
    } = member;
    let slug = membership.slug.as_str();
    let back = |query: &str| Ok(redirect(&format!("/{slug}/volumes?{query}")));
    if !manages(&membership.role) {
        return back("error=not-allowed");
    }
    let Some(new) = new_volume(&form) else {
        return back("error=machine");
    };
    let fields = format!(
        "{}\n{}\n{:?}\n{}",
        new.name, new.machine, new.reclaim, new.backup
    );
    let hash = ring::digest::digest(&ring::digest::SHA256, fields.as_bytes());
    let key = if form.key.is_empty() {
        Uuid::now_v7().to_string()
    } else {
        form.key
    };
    let volumes = state.volumes();
    let org = membership.organisation_id;
    let created = volumes.create_named(session.account_id, org, new, (&key, hash.as_ref()));
    back(outcome(created.await)?)
}

#[cfg(test)]
mod tests;
