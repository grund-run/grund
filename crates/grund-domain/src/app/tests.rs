use mire::{Aggregate, Command};

use super::*;
use grund_config::app::spec::{AppSpec, PortSpec, Protocol, StopSpec};

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn spec() -> AppSpec {
    AppSpec {
        image: "nginx".into(),
        command: Vec::new(),
        ports: vec![PortSpec {
            name: "http".into(),
            port: 80,
            protocol: Protocol::Http,
            public: false,
        }],
        memory_mib: 64,
        cpu_millis: 100,
        env: Vec::new(),
        volumes: Vec::new(),
        secrets: Vec::new(),
        check: None,
        stop: StopSpec::default(),
    }
}

fn fold(events: &[AppEvent]) -> App {
    let mut app = App::default();
    for event in events {
        app.apply(event);
    }
    app
}

fn created() -> App {
    let events = AppCommand::Create {
        actor: Uuid::nil(),
        organisation_id: Uuid::from_u128(1),
        name: AppName::parse("shop").unwrap(),
        settings: AppSettings::default(),
        at: at(),
    }
    .handle(&App::default())
    .unwrap();
    fold(&events)
}

#[test]
fn stack_ownership_is_durable_idempotent_and_cannot_be_reassigned() {
    let mut app = created();
    let stack_id = Uuid::from_u128(42);
    let command = AppCommand::AssignStack { stack_id, at: at() };
    let events = command.clone().handle(&app).unwrap();
    assert!(matches!(events.as_slice(),
        [AppEvent::StackOwnershipAssigned { stack_id: owner, .. }] if *owner == stack_id));
    for event in events {
        app.apply(&event);
    }
    assert!(command.handle(&app).unwrap().is_empty());
    assert_eq!(
        AppCommand::AssignStack {
            stack_id: Uuid::from_u128(43),
            at: at(),
        }
        .handle(&app),
        Err(AppError::StackOwned { stack_id })
    );
    let snapshot = serde_json::to_vec(&app).unwrap();
    assert_eq!(serde_json::from_slice::<App>(&snapshot).unwrap(), app);
    assert_eq!(app.stack_owner, Some(stack_id));
}

fn release(app: &App) -> Vec<AppEvent> {
    AppCommand::Release {
        actor: Uuid::nil(),
        spec: spec(),
        image_digest: format!("sha256:{}", "b".repeat(64)),
        platforms: vec!["x86_64".into()],
        secret_versions: Vec::new(),
        exposed_ports: Some(vec![80]),
        source: ReleaseSource::Api,
        external_release: None,
        request: None,
        rollback_of: None,
        note: String::new(),
        rollout_id: Uuid::from_u128(9),
        at: at(),
    }
    .handle(app)
    .unwrap()
}

#[test]
fn releases_are_numbered_from_one_and_each_starts_a_rollout() {
    let mut app = created();
    let events = release(&app);
    assert!(matches!(&events[0], AppEvent::ReleaseCreated { release } if release.number == 1));
    assert!(matches!(
        &events[1],
        AppEvent::RolloutStarted {
            from: None,
            to: 1,
            ..
        }
    ));
    for event in &events {
        app.apply(event);
    }
    assert_eq!(app.target(), Some(1));
    let second = release(&app);
    assert!(matches!(&second[0], AppEvent::ReleaseCreated { release } if release.number == 2));
    assert!(matches!(
        &second[1],
        AppEvent::RolloutSuperseded { by: 2, .. }
    ));
    assert!(matches!(&second[2], AppEvent::RolloutStarted { to: 2, .. }));
}

#[test]
fn a_restart_pins_the_running_release_and_refuses_stale_or_concurrent_requests() {
    let mut app = created();
    let restart = |expected_release| AppCommand::Restart {
        actor: Uuid::from_u128(12),
        expected_release,
        secret_versions: vec![SecretVersion {
            source: Default::default(),
            name: "token".into(),
            version: 4,
        }],
        rollout_id: Uuid::from_u128(13),
        at: at(),
    };
    assert_eq!(restart(1).handle(&app), Err(AppError::RestartNoBase));
    for event in release(&app) {
        app.apply(&event);
    }
    assert_eq!(restart(1).handle(&app), Err(AppError::RestartRollout));
    app.apply(&AppEvent::RolloutSucceeded {
        rollout_id: Uuid::from_u128(9),
        succeeded_at: at(),
    });
    app.apply(&AppEvent::CurrentReleaseSet {
        release: 1,
        set_at: at(),
    });
    assert_eq!(restart(2).handle(&app), Err(AppError::RestartStale));
    let pinned = app.release(1).unwrap().clone();
    let settings = app.settings.clone();
    let events = restart(1).handle(&app).unwrap();
    for event in &events {
        app.apply(event);
    }
    let next = app.release(2).unwrap();
    assert_eq!(next.spec, pinned.spec);
    assert_eq!(next.image_digest, pinned.image_digest);
    assert_eq!(next.platforms, pinned.platforms);
    assert_eq!(next.exposed_ports, pinned.exposed_ports);
    assert_eq!(next.secret_versions[0].version, 4);
    assert_eq!(next.note, "Restart");
    assert_eq!(app.settings, settings);
    assert_eq!(app.current_release, Some(1));
    assert!(app.rollout.as_ref().unwrap().serial);
    let restored: App = serde_json::from_value(serde_json::to_value(&app).unwrap()).unwrap();
    assert_eq!(restored, app);
    let mut legacy = serde_json::to_value(app.rollout.as_ref().unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("serial");
    assert!(!serde_json::from_value::<Rollout>(legacy).unwrap().serial);
    let mut legacy_event = serde_json::to_value(&events[1]).unwrap();
    legacy_event.as_object_mut().unwrap().remove("serial");
    assert!(matches!(
        serde_json::from_value::<AppEvent>(legacy_event).unwrap(),
        AppEvent::RolloutStarted { serial: false, .. }
    ));
}

#[test]
fn a_failed_release_without_rollback_halts_the_app_until_the_next() {
    let mut app = created();
    for event in release(&app) {
        app.apply(&event);
    }
    app.apply(&AppEvent::RolloutFailed {
        rollout_id: Uuid::from_u128(9),
        reason: "no".into(),
        rolled_back: false,
        failed_at: at(),
    });
    assert!(app.halted);
    assert_eq!(app.target(), None);
    for event in release(&app) {
        app.apply(&event);
    }
    assert!(!app.halted);
    assert_eq!(app.target(), Some(2));
}

fn running() -> App {
    let mut app = created();
    for event in release(&app) {
        app.apply(&event);
    }
    app.apply(&AppEvent::RolloutSucceeded {
        rollout_id: Uuid::from_u128(9),
        succeeded_at: at(),
    });
    app.apply(&AppEvent::CurrentReleaseSet {
        release: 1,
        set_at: at(),
    });
    app.apply(&AppEvent::ReplicaPlaced {
        replica_id: Uuid::from_u128(5),
        slot: 0,
        release: 1,
        machine_id: Uuid::from_u128(7),
        placement: 0,
        reason: PlaceReason::Rollout,
        placed_at: at(),
    });
    app
}

#[test]
fn a_halted_current_execution_resumes_without_a_new_release_or_replica() {
    let mut app = running();
    for event in release(&app) {
        app.apply(&event);
    }
    app.apply(&AppEvent::RolloutFailed {
        rollout_id: Uuid::from_u128(9),
        reason: "crashed".into(),
        rolled_back: false,
        failed_at: at(),
    });
    assert!(app.halted);
    assert_eq!(app.target(), None);
    let mut expected = app.clone();
    expected.halted = false;
    let command = AppCommand::ResumeCurrent {
        expected_release: 1,
        at: at(),
    };
    let events = command.clone().handle(&app).unwrap();
    assert_eq!(
        events,
        vec![AppEvent::CurrentReleaseResumed {
            release: 1,
            resumed_at: at(),
        }]
    );
    for event in events {
        app.apply(&event);
    }
    assert_eq!(app, expected);
    assert_eq!(app.current_release, Some(1));
    assert_eq!(app.target(), Some(1));
    assert_eq!(app.releases.len(), 2);
    assert!(command.handle(&app).unwrap().is_empty());
}

#[test]
fn resuming_refuses_a_changed_or_missing_current_release() {
    let mut app = running();
    let resume = |expected_release| AppCommand::ResumeCurrent {
        expected_release,
        at: at(),
    };
    assert_eq!(resume(2).handle(&app), Err(AppError::RestartStale));
    assert!(resume(1).handle(&app).unwrap().is_empty());
    app.current_release = None;
    assert_eq!(resume(1).handle(&app), Err(AppError::RestartStale));
    app.current_release = Some(2);
    assert_eq!(resume(2).handle(&app), Err(AppError::ReleaseNotFound));
}

#[test]
fn resuming_the_current_execution_supersedes_an_active_rollout() {
    let mut app = running();
    for event in release(&app) {
        app.apply(&event);
    }
    assert_eq!(app.target(), Some(2));
    let mut expected = app.clone();
    expected.rollout = None;
    let command = AppCommand::ResumeCurrent {
        expected_release: 1,
        at: at(),
    };
    let events = command.clone().handle(&app).unwrap();
    assert_eq!(
        events,
        vec![
            AppEvent::RolloutSuperseded {
                rollout_id: Uuid::from_u128(9),
                by: 1,
                superseded_at: at(),
            },
            AppEvent::CurrentReleaseResumed {
                release: 1,
                resumed_at: at(),
            },
        ]
    );
    for event in events {
        app.apply(&event);
    }
    assert_eq!(app, expected);
    assert_eq!(app.target(), Some(1));
    assert!(command.handle(&app).unwrap().is_empty());
}

#[test]
fn a_rollback_of_a_release_that_never_existed_is_refused() {
    let app = created();
    let refused = AppCommand::Release {
        actor: Uuid::nil(),
        spec: spec(),
        image_digest: String::new(),
        platforms: Vec::new(),
        exposed_ports: None,
        secret_versions: Vec::new(),
        source: ReleaseSource::Rollback,
        external_release: None,
        request: None,
        rollback_of: Some(4),
        note: String::new(),
        rollout_id: Uuid::nil(),
        at: at(),
    }
    .handle(&app);
    assert_eq!(refused, Err(AppError::ReleaseNotFound));
}

#[test]
fn a_deleted_app_removes_its_replicas_and_refuses_everything_after() {
    let mut app = created();
    app.apply(&AppEvent::ReplicaPlaced {
        replica_id: Uuid::from_u128(5),
        slot: 0,
        release: 1,
        machine_id: Uuid::from_u128(7),
        placement: 0,
        reason: PlaceReason::Scale,
        placed_at: at(),
    });
    let events = AppCommand::Delete {
        actor: Uuid::nil(),
        at: at(),
        purge_after: at() + chrono::Duration::days(7),
    }
    .handle(&app)
    .unwrap();
    assert_eq!(events.len(), 2);
    for event in &events {
        app.apply(event);
    }
    assert!(app.replicas.is_empty());
    assert_eq!(
        AppCommand::Delete {
            actor: Uuid::nil(),
            at: at(),
            purge_after: at() + chrono::Duration::days(7),
        }
        .handle(&app),
        Err(AppError::NotFound)
    );
}

#[test]
fn a_deleted_app_can_be_restored_only_before_its_deadline() {
    let mut app = created();
    let deadline = at() + chrono::Duration::days(7);
    for event in (AppCommand::Delete {
        actor: Uuid::nil(),
        at: at(),
        purge_after: deadline,
    })
    .handle(&app)
    .unwrap()
    {
        app.apply(&event);
    }
    assert_eq!(
        AppCommand::Restore {
            actor: Uuid::nil(),
            at: deadline
        }
        .handle(&app),
        Err(AppError::NotFound)
    );
    let restored = AppCommand::Restore {
        actor: Uuid::nil(),
        at: deadline - chrono::Duration::seconds(1),
    }
    .handle(&app)
    .unwrap();
    for event in &restored {
        app.apply(event);
    }
    assert!(!app.deleted);
    assert_eq!(app.purge_after, None);
    assert_eq!(
        AppCommand::Purge { at: deadline }.handle(&app),
        Err(AppError::NotFound)
    );
}

#[test]
fn a_purged_app_cannot_be_restored() {
    let mut app = created();
    let deadline = at() + chrono::Duration::days(7);
    for event in (AppCommand::Delete {
        actor: Uuid::nil(),
        at: at(),
        purge_after: deadline,
    })
    .handle(&app)
    .unwrap()
    {
        app.apply(&event);
    }
    for event in (AppCommand::Purge { at: deadline }).handle(&app).unwrap() {
        app.apply(&event);
    }
    assert!(app.deleted);
    assert_eq!(app.purge_after, None);
    assert_eq!(
        AppCommand::Restore {
            actor: Uuid::nil(),
            at: deadline
        }
        .handle(&app),
        Err(AppError::NotFound)
    );
}

#[test]
fn configuring_the_same_settings_changes_nothing() {
    let app = created();
    let events = AppCommand::Configure {
        actor: Uuid::nil(),
        settings: AppSettings::default(),
        at: at(),
    }
    .handle(&app)
    .unwrap();
    assert!(events.is_empty());
}
