use super::*;
use mire::{Aggregate, Command};

fn command(request: ReleaseRequest) -> AppCommand {
    AppCommand::Release {
        actor: Uuid::nil(),
        spec: templates::CATALOGUE[2].spec(false).unwrap(),
        image_digest: format!("sha256:{}", "a".repeat(64)),
        platforms: Vec::new(),
        exposed_ports: None,
        secret_versions: Vec::new(),
        source: ReleaseSource::Api,
        external_release: None,
        request: Some(request),
        rollback_of: None,
        note: String::new(),
        rollout_id: Uuid::nil(),
        at: DateTime::from_timestamp(1, 0).unwrap(),
    }
}

#[test]
fn retained_update_requests_replay_after_newer_releases_without_claiming_forest_ownership() {
    let first = ReleaseRequest {
        id: "first".into(),
        fingerprint: [1; 32],
    };
    let second = ReleaseRequest {
        id: "second".into(),
        fingerprint: [2; 32],
    };
    let mut app = App {
        exists: true,
        ..Default::default()
    };
    for request in [first.clone(), second] {
        for event in command(request).handle(&app).unwrap() {
            app.apply(&event);
        }
    }
    assert!(command(first.clone()).handle(&app).unwrap().is_empty());
    assert_eq!(app.releases.len(), 2);
    assert_eq!(app.external_owner, None);
    assert_eq!(
        command(ReleaseRequest {
            fingerprint: [3; 32],
            ..first
        })
        .handle(&app),
        Err(AppError::RequestConflict)
    );
    let restored: App = serde_json::from_slice(&serde_json::to_vec(&app).unwrap()).unwrap();
    assert_eq!(restored, app);
}

#[test]
fn historical_release_without_request_identity_still_hydrates() {
    let app = App {
        exists: true,
        ..Default::default()
    };
    let events = command(ReleaseRequest {
        id: "request".into(),
        fingerprint: [1; 32],
    })
    .handle(&app)
    .unwrap();
    let AppEvent::ReleaseCreated { release } = &events[0] else {
        panic!("release")
    };
    let mut value = serde_json::to_value(release).unwrap();
    value.as_object_mut().unwrap().remove("request");
    let historical: Release = serde_json::from_value(value).unwrap();
    assert_eq!(historical.request, None);
}
