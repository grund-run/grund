use grund_domain::app::App;

use super::*;

pub(super) async fn release(
    work: &mut Work<'_>,
    now: DateTime<Utc>,
    service: &Service,
    app: &App,
    (op, name): (&Operation, &str),
) -> Result<u32, Error> {
    let wanted = &service.release;
    let resume = op.compensating
        && app.current_release == Some(wanted.number)
        && app.release(wanted.number).is_some_and(|release| {
            release.spec == wanted.spec
                && release.image_digest == wanted.image_digest
                && release.secret_versions == wanted.secret_versions
        });
    let next = app.latest_release().map_or(1, |r| r.number + 1);
    let number = op.releases.get(name).copied().unwrap_or(next);
    if !resume && next != number {
        return Err(Error::Conflict);
    }
    let command = if resume {
        AppCommand::ResumeCurrent {
            expected_release: number,
            at: now,
        }
    } else {
        release_command(wanted, now)
    };
    work.app(service.app_id, command).await?;
    Ok(number)
}

fn release_command(release: &Release, at: DateTime<Utc>) -> AppCommand {
    AppCommand::Release {
        actor: Uuid::nil(),
        spec: release.spec.clone(),
        image_digest: release.image_digest.clone(),
        platforms: release.platforms.clone(),
        exposed_ports: release.exposed_ports.clone(),
        secret_versions: release.secret_versions.clone(),
        source: release.source,
        external_release: release.external_release.clone(),
        request: None,
        rollback_of: release.rollback_of,
        note: release.note.clone(),
        rollout_id: Uuid::now_v7(),
        at,
    }
}
