use uuid::Uuid;

use super::{ReleaseError, ReleaseOwner};

fn keystone() -> ReleaseOwner {
    ReleaseOwner {
        forest_organisation: "kjuulh".into(),
        project: "keystone".into(),
        destination: "grund-kjuulh-dev".into(),
        release: "r-17".into(),
        commit: "abc123".into(),
        prune: true,
    }
}

#[test]
fn the_request_key_names_the_destination_and_the_intent_once() {
    let owner = keystone();
    assert_eq!(
        owner.request_key("intent-1").unwrap(),
        "forest:grund-kjuulh-dev:intent-1"
    );
    assert_eq!(
        owner
            .request_key("forest:grund-kjuulh-dev:intent-1")
            .unwrap(),
        "forest:grund-kjuulh-dev:intent-1"
    );
    assert!(matches!(
        owner.request_key(""),
        Err(ReleaseError::Invalid(_))
    ));
    assert!(matches!(
        owner.request_key(&"x".repeat(120)),
        Err(ReleaseError::Invalid(_))
    ));
}

#[test]
fn owner_fields_are_required_and_bounded() {
    let mut owner = keystone();
    owner.project.clear();
    assert!(matches!(owner.validate(), Err(ReleaseError::Invalid(_))));
    let mut owner = keystone();
    owner.destination = "two words".into();
    assert!(matches!(owner.validate(), Err(ReleaseError::Invalid(_))));
    let mut owner = keystone();
    owner.release.clear();
    owner.commit.clear();
    assert!(owner.validate().is_ok());
}

#[test]
fn only_the_recorded_owner_releases_a_stack_and_unowned_stacks_are_adopted() {
    let owner = keystone();
    let row = owner.row(Uuid::nil(), false);
    assert!(owner.admit("keystone", None).is_ok());
    assert!(owner.admit("keystone", Some(&row)).is_ok());
    let mut next = keystone();
    next.release = "r-18".into();
    next.commit = "def456".into();
    assert!(next.admit("keystone", Some(&row)).is_ok());
    let mut foreign = keystone();
    foreign.project = "other".into();
    let Err(ReleaseError::ForeignOwner(message)) = foreign.admit("keystone", Some(&row)) else {
        panic!("a foreign owner must be refused");
    };
    assert!(
        message.contains("managed by Forest kjuulh/keystone"),
        "{message}"
    );
}
