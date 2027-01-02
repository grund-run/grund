use super::super::{App, AppCommand, AppError, AppEvent, ExternalRelease, Release, ReleaseRequest};

const MOST: u32 = 100_000;

pub(super) fn release(app: &App, command: AppCommand) -> Result<Vec<AppEvent>, AppError> {
    let AppCommand::Release {
        actor,
        spec,
        image_digest,
        platforms,
        exposed_ports,
        secret_versions,
        source,
        external_release,
        request,
        rollback_of,
        note,
        rollout_id,
        at,
    } = command
    else {
        unreachable!("release handles only AppCommand::Release");
    };
    if let Some(request) = &request
        && let Some(done) = repeated(app, request)?
    {
        return Ok(done);
    }
    check_owner(app, external_release.as_ref())?;
    if rollback_of.is_some_and(|n| !app.has_released(n)) {
        return Err(AppError::ReleaseNotFound);
    }
    let number = app.latest_release().map_or(1, |r| r.number + 1);
    if number > MOST {
        return Err(AppError::TooManyReleases);
    }
    let release = Release {
        number,
        spec,
        image_digest,
        platforms,
        exposed_ports,
        secret_versions,
        source,
        rollback_of,
        note,
        created_by: actor,
        external_release,
        request,
        created_at: at,
    };
    let superseded = app
        .rollout
        .as_ref()
        .map(|rollout| AppEvent::RolloutSuperseded {
            rollout_id: rollout.rollout_id,
            by: number,
            superseded_at: at,
        });
    let started = AppEvent::RolloutStarted {
        rollout_id,
        from: app.current_release,
        to: number,
        started_at: at,
        serial: false,
    };
    Ok([AppEvent::ReleaseCreated { release }]
        .into_iter()
        .chain(superseded)
        .chain([started])
        .collect())
}

fn repeated(app: &App, request: &ReleaseRequest) -> Result<Option<Vec<AppEvent>>, AppError> {
    match app.update_requests.get(&request.id) {
        None => Ok(None),
        Some(made) if made.fingerprint == request.fingerprint => Ok(Some(Vec::new())),
        Some(_) => Err(AppError::RequestConflict),
    }
}

fn check_owner(app: &App, origin: Option<&ExternalRelease>) -> Result<(), AppError> {
    let conflict = origin.is_some_and(|origin| {
        app.external_owner.as_ref().is_some_and(|owner| {
            owner.0 != origin.forest_organisation
                || owner.1 != origin.destination
                || owner.2 != origin.project
        })
    });
    if conflict {
        Err(AppError::ExternalOwnerConflict)
    } else {
        Ok(())
    }
}
