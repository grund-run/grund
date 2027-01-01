use super::{Volume, VolumeCommand, VolumeError, VolumeEvent, VolumeStatus};

pub(super) fn request(
    state: &Volume,
    command: VolumeCommand,
) -> Result<Vec<VolumeEvent>, VolumeError> {
    use VolumeEvent as E;
    use VolumeStatus as S;
    let VolumeCommand::Request {
        organisation_id,
        app_id,
        name,
        path,
        source,
        backup,
        size_gib,
        at,
    } = command
    else {
        return Ok(vec![]);
    };
    if size_gib.is_some_and(|size| !(1..=4096).contains(&size))
        || (size_gib.is_some() && source.is_some())
    {
        return Err(VolumeError::InvalidSize);
    }
    if state.lost_host_id.is_some() {
        return Err(VolumeError::Lost);
    }
    Ok(if let Some(status) = state.status {
        if matches!(status, S::PendingDeletion | S::Deleting | S::Deleted) {
            return Err(VolumeError::Deleting);
        }
        if state.organisation_id != Some(organisation_id)
            || state.app_id != Some(app_id)
            || state.name != name
        {
            return Err(VolumeError::WrongOwner);
        }
        if state.source != source {
            return Err(VolumeError::SourceChanged);
        }
        if state.size_gib != size_gib {
            return Err(VolumeError::SizeChanged);
        }
        if state.backup != backup {
            vec![E::BackupPolicySet { backup, set_at: at }]
        } else {
            vec![]
        }
    } else {
        vec![E::Requested {
            organisation_id,
            app_id,
            name,
            path,
            source,
            size_gib,
            backup,
            requested_at: at,
        }]
    })
}
