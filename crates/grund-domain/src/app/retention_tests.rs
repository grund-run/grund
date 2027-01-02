use std::collections::BTreeSet;

use chrono::DateTime;
use grund_config::app::spec::{AppName, AppSettings, AppSpec, SecretEnv, StopSpec};
use mire::{Aggregate, Command};
use uuid::Uuid;

use super::super::{App, AppCommand, AppError, AppEvent, ReleaseRequest, ReleaseSource};

fn release(secrets: &[&str], request: Option<(&str, u8)>, rollback_of: Option<u32>) -> AppCommand {
    AppCommand::Release {
        actor: Uuid::nil(),
        spec: AppSpec {
            image: "nginx".into(),
            command: Vec::new(),
            ports: Vec::new(),
            memory_mib: 64,
            cpu_millis: 100,
            env: Vec::new(),
            secrets: secrets
                .iter()
                .map(|env| SecretEnv {
                    env: (*env).into(),
                    secret: env.to_lowercase().replace('_', "-"),
                })
                .collect(),
            check: None,
            stop: StopSpec::default(),
            volumes: Vec::new(),
        },
        image_digest: format!("sha256:{}", "b".repeat(64)),
        platforms: Vec::new(),
        exposed_ports: None,
        secret_versions: Vec::new(),
        source: ReleaseSource::Api,
        external_release: None,
        request: request.map(|(id, print)| ReleaseRequest {
            id: id.into(),
            fingerprint: [print; 32],
        }),
        rollback_of,
        note: String::new(),
        rollout_id: Uuid::now_v7(),
        at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
    }
}

fn apply(app: &mut App, events: &[AppEvent]) {
    for event in events {
        app.apply(event);
    }
}

fn deploy(app: &mut App, command: AppCommand) {
    let events = command.handle(app).unwrap();
    apply(app, &events);
    let (to, rollout_id) = app.rollout.as_ref().map(|r| (r.to, r.rollout_id)).unwrap();
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    apply(
        app,
        &[
            AppEvent::CurrentReleaseSet {
                release: to,
                set_at: at,
            },
            AppEvent::RolloutSucceeded {
                rollout_id,
                succeeded_at: at,
            },
        ],
    );
}

fn created() -> App {
    let mut app = App::default();
    app.apply(&AppEvent::Created {
        organisation_id: Uuid::from_u128(1),
        name: AppName::parse("shop").unwrap(),
        settings: AppSettings::default(),
        created_by: Uuid::nil(),
        created_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
    });
    app
}

fn numbers(app: &App) -> BTreeSet<u32> {
    app.releases.iter().map(|release| release.number).collect()
}

fn history() -> App {
    let mut app = created();
    for n in 1..=60 {
        let secrets: &[&str] = if n == 5 {
            &["OLD_TOKEN", "TOKEN"]
        } else {
            &["TOKEN"]
        };
        deploy(
            &mut app,
            release(secrets, (n == 7).then_some(("update-7", 7)), None),
        );
    }
    app
}

#[test]
fn a_long_history_keeps_only_the_releases_decisions_read() {
    let mut app = history();
    assert_eq!(numbers(&app), BTreeSet::from([5, 59, 60]));
    let events = release(&["TOKEN"], None, None).handle(&app).unwrap();
    apply(&mut app, &events);
    assert_eq!(
        numbers(&app),
        BTreeSet::from([5, 59, 60, 61]),
        "the rollout's two"
    );
    assert_eq!(app.latest_release().unwrap().number, 61);
    assert!(
        app.releases
            .iter()
            .any(|r| r.spec.secrets.iter().any(|s| s.env == "OLD_TOKEN"))
    );
}

#[test]
fn a_release_a_replica_still_runs_is_kept() {
    let mut app = history();
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    app.apply(&AppEvent::ReplicaPlaced {
        replica_id: Uuid::from_u128(3),
        slot: 0,
        release: 60,
        machine_id: Uuid::nil(),
        placement: 0,
        reason: super::super::PlaceReason::Rollout,
        placed_at: at,
    });
    for _ in 0..3 {
        deploy(&mut app, release(&["TOKEN"], None, None));
    }
    assert_eq!(numbers(&app), BTreeSet::from([5, 60, 62, 63]));
    assert!(app.release(60).is_some());
}

#[test]
fn an_unbounded_snapshot_decodes_to_the_state_its_facts_fold_to() {
    let app = history();
    let mut old = serde_json::to_value(&app).unwrap();
    let mut unbounded = created();
    for n in 1..=60 {
        let secrets: &[&str] = if n == 5 {
            &["OLD_TOKEN", "TOKEN"]
        } else {
            &["TOKEN"]
        };
        let events = release(secrets, (n == 7).then_some(("update-7", 7)), None)
            .handle(&unbounded)
            .unwrap();
        let AppEvent::ReleaseCreated { release } = &events[0] else {
            panic!()
        };
        unbounded.releases.push(release.clone());
    }
    old["releases"] = serde_json::to_value(&unbounded.releases).unwrap();
    old.as_object_mut().unwrap().remove("update_requests");
    assert_eq!(old["releases"].as_array().unwrap().len(), 60);
    let decoded: App = serde_json::from_value(old).unwrap();
    assert_eq!(decoded.releases.len(), 3);
    let reencoded: App = serde_json::from_value(serde_json::to_value(&decoded).unwrap()).unwrap();
    assert_eq!(reencoded, decoded, "retention is idempotent");
    assert_eq!(decoded.update_requests, app.update_requests);
    assert_eq!(decoded.releases, app.releases);
}

#[test]
fn a_repeated_update_request_is_recognised_after_its_release_is_dropped() {
    let app = history();
    assert!(app.release(7).is_none());
    assert_eq!(app.update_requests["update-7"].release, 7);
    assert_eq!(
        release(&["TOKEN"], Some(("update-7", 7)), None).handle(&app),
        Ok(Vec::new())
    );
    assert_eq!(
        release(&["TOKEN"], Some(("update-7", 8)), None).handle(&app),
        Err(AppError::RequestConflict)
    );
}

#[test]
fn a_rollback_may_name_any_release_ever_made() {
    let app = history();
    assert!(app.release(12).is_none());
    let events = release(&["TOKEN"], None, Some(12)).handle(&app).unwrap();
    assert!(
        matches!(&events[0], AppEvent::ReleaseCreated { release } if release.rollback_of == Some(12))
    );
    for missing in [0, 61] {
        assert_eq!(
            release(&["TOKEN"], None, Some(missing)).handle(&app),
            Err(AppError::ReleaseNotFound)
        );
    }
}
