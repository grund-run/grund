use std::collections::BTreeMap;

use chrono::DateTime;
use grund_config::app::spec::{AppSettings, AppSpec, SecretEnv, StopSpec};
use mire::Aggregate;
use uuid::Uuid;

use super::super::{Event, Kind, Operation, Revision, Service, Stack, Status, Step};
use crate::app::{Release, ReleaseSource, SecretVersion};

#[derive(Clone, Copy)]
struct Shape {
    volume: bool,
    exclusive: bool,
    bound: bool,
    pinned: bool,
}

fn service(name: &str, release: u32, shape: Shape) -> Service {
    let volumes = if shape.volume {
        vec![serde_json::from_value(serde_json::json!({"name": "data", "path": "/data"})).unwrap()]
    } else {
        Vec::new()
    };
    let secrets = if shape.bound {
        vec![SecretEnv {
            env: "TOKEN".into(),
            secret: "token".into(),
        }]
    } else {
        Vec::new()
    };
    let pins = if shape.pinned {
        vec![
            serde_json::from_value::<SecretVersion>(
                serde_json::json!({"name": "token", "version": release}),
            )
            .unwrap(),
        ]
    } else {
        Vec::new()
    };
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    Service {
        app_id: Uuid::from_u128(name.len() as u128),
        app_name: format!("shop-{name}-a1b2"),
        release: Release {
            number: release,
            spec: AppSpec {
                image: "nginx".into(),
                command: Vec::new(),
                ports: Vec::new(),
                memory_mib: 64,
                cpu_millis: 100,
                env: Vec::new(),
                secrets,
                check: None,
                stop: StopSpec::default(),
                volumes,
            },
            image_digest: format!("sha256:{release}"),
            platforms: Vec::new(),
            exposed_ports: None,
            secret_versions: pins,
            source: ReleaseSource::Api,
            external_release: None,
            request: None,
            rollback_of: None,
            note: String::new(),
            created_by: Uuid::nil(),
            created_at: at,
        },
        settings: AppSettings::default(),
        depends_on: Vec::new(),
        exclusive: shape.exclusive,
        template: None,
    }
}

fn revision(number: u32) -> Revision {
    let mut services = BTreeMap::new();
    let plain = Shape {
        volume: false,
        exclusive: false,
        bound: false,
        pinned: false,
    };
    services.insert("web".into(), service("web", number, plain));
    if number < 40 {
        let db = Shape {
            volume: number < 20,
            exclusive: (10..30).contains(&number),
            ..plain
        };
        services.insert("db".into(), service("db", number, db));
    }
    if number % 50 < 25 {
        let worker = Shape {
            bound: number < 120,
            pinned: number.is_multiple_of(7),
            ..plain
        };
        services.insert("worker".into(), service("worker", number, worker));
    }
    Revision {
        number,
        yaml: "x".repeat(2_000),
        services,
        public_service: Some("web".into()),
        public_port: None,
        created_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        created_by: Uuid::nil(),
        rollback_of: None,
    }
}

fn deploy(target: u32, previous: u32) -> Operation {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    Operation {
        id: Uuid::from_u128(u128::from(target)),
        kind: Kind::Deploy,
        target_revision: target,
        previous_revision: previous,
        order: vec!["web".into()],
        cursor: 0,
        step: Step::Pending,
        started_at: at,
        deadline: at,
        compensating: false,
        failure: None,
        releases: BTreeMap::new(),
        halting: false,
        delete_volumes: false,
    }
}

fn history(count: u32) -> (Stack, BTreeMap<u32, Revision>) {
    let mut stack = Stack::default();
    stack.apply(&Event::Created {
        organisation_id: Uuid::nil(),
        name: "shop".into(),
    });
    let mut all = BTreeMap::new();
    for number in 1..=count {
        all.insert(number, revision(number));
        stack.apply(&Event::RevisionRequested {
            revision: revision(number),
            operation: deploy(number, number - 1),
        });
        stack.apply(&Event::OperationCompleted {
            applied_revision: number,
            status: Status::Ready,
            purge_after: None,
            failure: None,
        });
    }
    (stack, all)
}

fn answers(revisions: &BTreeMap<u32, Revision>) -> Vec<String> {
    let latest = |name: &str| {
        revisions
            .values()
            .rev()
            .find_map(|revision| revision.services.get(name))
            .map(|service| service.release.number)
    };
    let pin = revisions.values().rev().find_map(|revision| {
        let prior = revision.services.get("worker")?;
        prior
            .release
            .spec
            .secrets
            .iter()
            .any(|b| b.env == "TOKEN")
            .then(|| prior.release.secret_versions.first().map(|pin| pin.version))
            .flatten()
    });
    let any = |name: &str, test: fn(&Service) -> bool| {
        revisions
            .values()
            .any(|revision| revision.services.get(name).is_some_and(test))
    };
    vec![
        format!(
            "latest {:?} {:?} {:?}",
            latest("web"),
            latest("db"),
            latest("worker")
        ),
        format!("pin {pin:?}"),
        format!(
            "stateful {} {}",
            any("db", |s| s.exclusive || !s.release.spec.volumes.is_empty()),
            any("web", |s| s.exclusive || !s.release.spec.volumes.is_empty())
        ),
        format!(
            "bound {}",
            any("worker", |s| !s.release.spec.secrets.is_empty())
        ),
        format!(
            "volumes {}",
            revisions
                .values()
                .any(|revision| revision.services.values().any(|s| !s
                    .release
                    .spec
                    .volumes
                    .is_empty()))
        ),
    ]
}

#[test]
fn a_long_history_keeps_few_revisions_and_answers_as_all_of_them() {
    for count in [1, 2, 9, 19, 20, 29, 39, 40, 41, 120, 121, 300] {
        let (stack, all) = history(count);
        assert!(
            stack.revisions.len() <= 12,
            "{count}: {:?}",
            stack.revisions.keys()
        );
        assert_eq!(answers(&stack.revisions), answers(&all), "{count}");
        for kept in [count, count - 1, 1] {
            assert!(
                kept == 0 || stack.revisions.contains_key(&kept),
                "{count}: {kept}"
            );
        }
    }
}

#[test]
fn an_unbounded_snapshot_decodes_to_the_state_its_events_fold_to() {
    let (folded, all) = history(300);
    let mut stored = serde_json::to_value(&folded).unwrap();
    stored["revisions"] = serde_json::to_value(&all).unwrap();
    let decoded: Stack = serde_json::from_value(stored).unwrap();
    assert_eq!(decoded, folded);
    let mut next = decoded.clone();
    let mut expected = folded;
    let event = Event::RevisionRequested {
        revision: revision(301),
        operation: deploy(301, 300),
    };
    next.apply(&event);
    expected.apply(&event);
    assert_eq!(next, expected);
}

#[test]
fn an_operation_keeps_the_revisions_it_moves_between() {
    let (mut stack, _) = history(100);
    let mut rollback = deploy(101, 100);
    rollback.kind = Kind::Rollback;
    rollback.previous_revision = 100;
    let mut target = revision(50);
    target.number = 101;
    target.rollback_of = Some(50);
    stack.apply(&Event::RevisionRequested {
        revision: target,
        operation: rollback,
    });
    assert!(stack.revisions.contains_key(&100));
    assert!(stack.revisions.contains_key(&101));
}
