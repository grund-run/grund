use uuid::Uuid;

use super::{Prune, inventory, request_key};
use crate::services::stack_release::ReleaseError;

fn prune<'a>(stacks: &'a [String], all: bool) -> Prune<'a> {
    Prune {
        actor: Uuid::nil(),
        org: Uuid::nil(),
        forest_organisation: "kjuulh",
        project: "keystone",
        destination: "grund-kjuulh-dev",
        inventory: stacks,
        all,
        intent: "release-7",
    }
}

#[test]
fn an_empty_inventory_is_refused_unless_every_stack_is_pruned_on_purpose() {
    assert!(matches!(
        inventory(&prune(&[], false)),
        Err(ReleaseError::Invalid(_))
    ));
    assert!(inventory(&prune(&[], true)).unwrap().is_empty());
    let listed = ["keystone".to_owned()];
    assert!(matches!(
        inventory(&prune(&listed, true)),
        Err(ReleaseError::Invalid(_))
    ));
    assert_eq!(inventory(&prune(&listed, false)).unwrap().len(), 1);
}

#[test]
fn an_inventory_names_each_stack_once_and_at_most_thirty_two() {
    let twice = ["a".to_owned(), "a".to_owned()];
    assert!(matches!(
        inventory(&prune(&twice, false)),
        Err(ReleaseError::Invalid(_))
    ));
    let many: Vec<String> = (0..33).map(|i| format!("s{i}")).collect();
    assert!(matches!(
        inventory(&prune(&many, false)),
        Err(ReleaseError::Invalid(_))
    ));
}

#[test]
fn each_pruned_stack_has_its_own_stable_short_request_key() {
    let listed = ["keystone".to_owned()];
    let request = prune(&listed, false);
    assert_eq!(request_key(&request, "a"), request_key(&request, "a"));
    assert_ne!(request_key(&request, "a"), request_key(&request, "b"));
    assert!(request_key(&request, "a").len() <= 128);
}
