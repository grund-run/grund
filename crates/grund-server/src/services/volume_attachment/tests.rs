use grund_config::stack::volume_edit::EditError;

use super::{MANAGED, attachable, claimed_at, edit_error, stack_error};
use crate::services::stacks::Error;
use crate::services::volumes::{VolumesError, resources::tests::volume};

#[test]
fn only_an_unclaimed_live_volume_is_attached() {
    assert!(attachable(&volume("available")).is_ok());
    assert!(attachable(&volume("released")).is_ok());
    match attachable(&volume("attached")) {
        Err(VolumesError::Claimed { holder }) => assert_eq!(holder, "service db of stack shop"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        attachable(&volume("deleting")),
        Err(VolumesError::Invalid(_))
    ));
}

#[test]
fn a_detached_volume_is_found_at_its_stack_service_mount() {
    let attached = volume("attached");
    let (stack, mount) = claimed_at(&attached).unwrap();
    assert_eq!((stack, mount.service, mount.mount), ("shop", "db", "data"));
    assert!(claimed_at(&volume("released")).is_err());
    let mut by_app = volume("attached");
    by_app.stack_name = None;
    assert!(matches!(claimed_at(&by_app), Err(VolumesError::Invalid(_))));
}

#[test]
fn a_stack_refusal_becomes_a_volume_refusal_that_names_the_stack() {
    match stack_error("shop", Error::NotFound) {
        VolumesError::Invalid(message) => assert_eq!(message, "there is no stack shop"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        stack_error("shop", Error::Conflict),
        VolumesError::Conflict
    ));
    assert!(matches!(
        stack_error("shop", Error::IdempotencyConflict),
        VolumesError::Conflict
    ));
    match stack_error("shop", Error::Busy) {
        VolumesError::Invalid(message) => assert_eq!(message, "another stack operation is active"),
        other => panic!("{other:?}"),
    }
    let internal = stack_error("shop", Error::Internal(anyhow::anyhow!("down")));
    assert!(matches!(internal, VolumesError::Internal(_)));
}

#[test]
fn an_edit_refusal_keeps_its_plain_message() {
    match edit_error(EditError::Unsupported) {
        VolumesError::Invalid(message) => assert_eq!(message, "edit the stack file"),
        other => panic!("{other:?}"),
    }
    match edit_error(EditError::NoService("cache".into())) {
        VolumesError::Invalid(message) => assert_eq!(message, "the stack has no service cache"),
        other => panic!("{other:?}"),
    }
    assert_eq!(MANAGED, "managed declaratively: change forest.cue");
}
