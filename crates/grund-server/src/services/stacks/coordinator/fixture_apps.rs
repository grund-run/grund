use grund_domain::app::{AppEvent, PlaceReason};

use super::*;

pub async fn app(
    work: &mut Work<'_>,
    (org, stack_id, machine): (Uuid, Uuid, Uuid),
    app_name: &str,
    member: &str,
    at: DateTime<Utc>,
) -> anyhow::Result<Service> {
    let app_id = Uuid::now_v7();
    let settings = grund_config::app::spec::AppSettings::default();
    let create = AppCommand::Create {
        actor: Uuid::nil(),
        organisation_id: org,
        name: AppName::parse(app_name)?,
        settings: settings.clone(),
        at,
    };
    work.app(app_id, create).await?;
    work.app(app_id, AppCommand::AssignStack { stack_id, at })
        .await?;
    work.app(app_id, release(at)?).await?;
    run(work, app_id, machine, at).await?;
    let release = work.load_app(app_id).await?.releases[0].clone();
    let depends_on = if member == "consumer" {
        vec!["producer".into()]
    } else {
        Vec::new()
    };
    Ok(Service {
        app_id,
        app_name: app_name.into(),
        release,
        settings,
        depends_on,
        exclusive: false,
        template: None,
    })
}

fn release(at: DateTime<Utc>) -> anyhow::Result<AppCommand> {
    let mut spec = grund_domain::app::templates::find("redis")
        .context("Redis catalogue entry")?
        .spec(false)
        .context("Redis catalogue spec")?;
    spec.volumes.clear();
    spec.secrets.clear();
    Ok(AppCommand::Release {
        actor: Uuid::nil(),
        spec,
        image_digest: format!("sha256:{}", "a".repeat(64)),
        platforms: Vec::new(),
        exposed_ports: None,
        secret_versions: Vec::new(),
        source: ReleaseSource::File,
        external_release: None,
        request: None,
        rollback_of: None,
        note: String::new(),
        rollout_id: Uuid::now_v7(),
        at,
    })
}

async fn run(
    work: &mut Work<'_>,
    app_id: Uuid,
    machine: Uuid,
    at: DateTime<Utc>,
) -> anyhow::Result<()> {
    let app = work.load_app(app_id).await?;
    let rollout_id = app.rollout.context("rollout")?.rollout_id;
    let replica_id = Uuid::now_v7();
    let events = vec![
        AppEvent::RolloutSucceeded {
            rollout_id,
            succeeded_at: at,
        },
        AppEvent::CurrentReleaseSet {
            release: 1,
            set_at: at,
        },
        AppEvent::ReplicaPlaced {
            replica_id,
            slot: 0,
            release: 1,
            machine_id: machine,
            placement: 0,
            reason: PlaceReason::Scale,
            placed_at: at,
        },
    ];
    work.app_decide(app_id, |_| Ok((events, ()))).await?;
    let report = apps::Report {
        replica_id,
        state: "running",
        ready: true,
        ready_since: Some(at - Duration::hours(1)),
        restarts: 0,
        last_exit_code: 0,
        reason: "",
        idle: false,
    };
    apps::record_reports(work.sql(), machine, &[report], at).await?;
    Ok(())
}
