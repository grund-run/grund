use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::super::{App, AppCommand, AppError, AppEvent, ReleaseSource, SecretVersion};

pub(super) fn restart(
    app: &App,
    actor: Uuid,
    expected_release: u32,
    secret_versions: Vec<SecretVersion>,
    (rollout_id, at): (Uuid, DateTime<Utc>),
) -> Result<Vec<AppEvent>, AppError> {
    if app.rollout.is_some() {
        return Err(AppError::RestartRollout);
    }
    if app.halted || app.current_release.is_none() {
        return Err(AppError::RestartNoBase);
    }
    if app.current_release != Some(expected_release) {
        return Err(AppError::RestartStale);
    }
    let running = app
        .release(expected_release)
        .ok_or(AppError::RestartNoBase)?;
    let mut events = super::release::release(
        app,
        AppCommand::Release {
            actor,
            spec: running.spec.clone(),
            image_digest: running.image_digest.clone(),
            platforms: running.platforms.clone(),
            exposed_ports: running.exposed_ports.clone(),
            secret_versions,
            source: ReleaseSource::Dashboard,
            external_release: None,
            request: None,
            rollback_of: Some(expected_release),
            note: "Restart".into(),
            rollout_id,
            at,
        },
    )?;
    for event in &mut events {
        if let AppEvent::RolloutStarted { serial, .. } = event {
            *serial = true;
        }
    }
    Ok(events)
}

pub(super) fn resume_current(
    app: &App,
    expected_release: u32,
    at: DateTime<Utc>,
) -> Result<Vec<AppEvent>, AppError> {
    if app.current_release != Some(expected_release) {
        return Err(AppError::RestartStale);
    }
    if app.release(expected_release).is_none() {
        return Err(AppError::ReleaseNotFound);
    }
    if !app.halted && app.rollout.is_none() {
        return Ok(Vec::new());
    }
    let superseded = app
        .rollout
        .as_ref()
        .map(|rollout| AppEvent::RolloutSuperseded {
            rollout_id: rollout.rollout_id,
            by: expected_release,
            superseded_at: at,
        });
    let resumed = AppEvent::CurrentReleaseResumed {
        release: expected_release,
        resumed_at: at,
    };
    Ok(superseded.into_iter().chain([resumed]).collect())
}
