use buffa::{Message, MessageField};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use grund_domain::volume::Reclaim;
use grund_proto::grund::volume::v1::{CreateVolumeRequest, CreateVolumeResponse};
use grund_store::machines::MachineRow;
use uuid::Uuid;

use super::{Access, VolumeApi, failed, organisation_message};
use crate::{
    api::principal,
    services::{
        VolumesState,
        volumes::creation::{NewVolume, machine_name},
    },
};

pub(super) fn reclaim(value: &str) -> Result<Reclaim, ConnectError> {
    match value {
        "retain" | "" => Ok(Reclaim::Retain),
        "delete" => Ok(Reclaim::Delete),
        _ => Err(ConnectError::invalid_argument(
            "reclaim must be retain or delete",
        )),
    }
}

fn machine_named(machines: &[MachineRow], machine: &str) -> Option<Uuid> {
    let id = Uuid::parse_str(machine).ok();
    machines
        .iter()
        .find(|row| Some(row.machine_id) == id || machine_name(row) == machine)
        .map(|row| row.machine_id)
}

pub(in crate::api::volume) async fn create(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: CreateVolumeRequest,
) -> ServiceResult<CreateVolumeResponse> {
    let caller = principal(ctx)?;
    let org = api.member(&caller, &r.organisation, Access::Manage).await?;
    let org = org.organisation_id;
    let machines = grund_store::machines::organisation_machines(&api.state.pool, org)
        .await
        .map_err(|e| failed(anyhow::Error::from(e).into()))?;
    let machine = machine_named(&machines, &r.machine)
        .ok_or_else(|| ConnectError::not_found("no such machine in this organisation"))?;
    let hash = ring::digest::digest(&ring::digest::SHA256, &r.encode_to_vec());
    let new = NewVolume {
        name: r.volume,
        machine,
        source: Some(r.source).filter(|source| !source.is_empty()),
        backup: r.backup,
        reclaim: reclaim(&r.reclaim)?,
    };
    let receipt = (r.idempotency_key.as_str(), hash.as_ref());
    let volumes = api.state.volumes();
    let created = volumes.create_named(caller.account_id, org, new, receipt);
    let volume = organisation_message(&created.await.map_err(failed)?);
    Response::ok(CreateVolumeResponse {
        volume: MessageField::from(volume),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests;
