use chrono::{DateTime, Duration, Utc};
use grund_config::app::{file::parse_app, spec::AppSettings};
use grund_domain::app::{AppCommand, AppEvent, DrainReason, PlaceReason, ReleaseSource};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{eventing::Log, work::Work};

const YAML: &str = "apps:\n  web:\n    image: ghcr.io/acme/shop:2026-12-01.1\n    command: [./shop, serve]\n    copies: 2\n    ports:\n      - name: http\n        port: 8080\n        public: true\n    resources:\n      memory: 512 MiB\n      cpu: 0.5\n    env:\n      DATABASE_URL: postgres://shop@db.grund.internal:5432/shop\n      RUST_LOG: info,shop=debug\n      OTEL_EXPORTER_OTLP_ENDPOINT: http://otel.grund.internal:4317\n      PUBLIC_URL: https://shop.example.com\n      FEATURE_FLAGS: checkout-v2,search-v3,recommendations\n    secrets:\n      DATABASE_PASSWORD: db-password\n      SESSION_KEY: session-key\n    check:\n      http: /healthz\n";

pub(crate) fn at(n: u32) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap() + Duration::seconds(i64::from(n) * 60)
}

pub(crate) fn release(n: u32) -> anyhow::Result<AppCommand> {
    let mut declared = parse_app(YAML, "web")?;
    declared.spec.image = format!("ghcr.io/acme/shop:2026-12-01.{n}");
    Ok(AppCommand::Release {
        actor: Uuid::nil(),
        spec: declared.spec,
        image_digest: format!("sha256:{:064x}", n),
        platforms: vec!["linux/amd64".into(), "linux/arm64".into()],
        exposed_ports: Some(vec![8080]),
        secret_versions: serde_json::from_value(serde_json::json!([
            {"name": "db-password", "version": 1}, {"name": "session-key", "version": 1}
        ]))?,
        source: ReleaseSource::Api,
        external_release: None,
        request: None,
        rollback_of: None,
        note: format!("deploy {n} from CI"),
        rollout_id: Uuid::now_v7(),
        at: at(n),
    })
}

fn rolled_out(app: &grund_domain::app::App, to: u32) -> Vec<AppEvent> {
    let (machine, at) = (Uuid::from_u128(7), at(to));
    let mut events = Vec::new();
    for slot in 0..2 {
        events.push(AppEvent::ReplicaPlaced {
            replica_id: Uuid::now_v7(),
            slot,
            release: to,
            machine_id: machine,
            placement: app.next_placement + u64::from(slot),
            reason: PlaceReason::Rollout,
            placed_at: at,
        });
    }
    for old in &app.replicas {
        let replica_id = old.replica_id;
        events.push(AppEvent::ReplicaDraining {
            replica_id,
            reason: DrainReason::Replaced,
            draining_at: at,
        });
        events.push(AppEvent::ReplicaRemoved {
            replica_id,
            removed_at: at,
        });
    }
    let rollout_id = app
        .rollout
        .as_ref()
        .map_or_else(Uuid::nil, |r| r.rollout_id);
    events.push(AppEvent::CurrentReleaseSet {
        release: to,
        set_at: at,
    });
    events.push(AppEvent::RolloutSucceeded {
        rollout_id,
        succeeded_at: at,
    });
    events
}

pub(crate) async fn deploy(
    log: &Log,
    app: Uuid,
    (from, to): (u32, u32),
    unit: usize,
) -> anyhow::Result<()> {
    for chunk in (from..=to).collect::<Vec<_>>().chunks(unit) {
        let mut work = Work::begin(log, Uuid::now_v7(), "fixture").await?;
        for &n in chunk {
            work.app(app, release(n)?).await?;
            work.app_decide(app, |state| Ok((rolled_out(state, n), ())))
                .await?;
        }
        work.commit().await?;
    }
    Ok(())
}

pub(crate) async fn grown(pool: &PgPool, releases: u32) -> anyhow::Result<(Log, Uuid, Uuid)> {
    crate::migrate(pool).await?;
    let (org, app) = (Uuid::now_v7(), Uuid::now_v7());
    let log = Log::new(pool.clone());
    let mut work = Work::begin(&log, Uuid::now_v7(), "fixture").await?;
    let create = AppCommand::Create {
        actor: Uuid::nil(),
        organisation_id: org,
        name: grund_config::app::spec::AppName::parse("shop")?,
        settings: AppSettings::default(),
        at: at(0),
    };
    work.app(app, create).await?;
    work.commit().await?;
    deploy(&log, app, (1, releases), 25).await?;
    Ok((log, org, app))
}

pub(crate) async fn unbound_snapshot(pool: &PgPool, app: Uuid) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE mire_snapshots SET state = state - 'update_requests' || jsonb_build_object('releases', ( \
           SELECT jsonb_agg(data->'release' ORDER BY version) FROM mire_events \
           WHERE tenant='grund' AND stream_id=$1 AND event_type='grund-app.release-created')) \
         WHERE tenant='grund' AND stream_id=$1",
    )
    .bind(format!("grund-app-{app}"))
    .execute(pool)
    .await?;
    Ok(())
}
