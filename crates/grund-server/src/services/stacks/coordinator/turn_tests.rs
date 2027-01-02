use super::fail::reverse_attempted;
use super::recovery::recovery_due;
use super::replicas::{replica_ready, replicas_ready};
use super::*;

fn operation(step: Step, cursor: usize) -> Operation {
    let at = DateTime::from_timestamp(1_000, 0).unwrap();
    Operation {
        id: Uuid::from_u128(1),
        kind: Kind::Deploy,
        target_revision: 2,
        previous_revision: 1,
        order: vec!["database".into(), "worker".into(), "web".into()],
        cursor,
        step,
        started_at: at,
        deadline: at + Duration::seconds(1800),
        compensating: false,
        failure: None,
        releases: BTreeMap::new(),
        halting: false,
        delete_volumes: false,
    }
}

fn replica(now: DateTime<Utc>) -> apps::ReplicaRow {
    apps::ReplicaRow {
        replica_id: Uuid::from_u128(2),
        app_id: Uuid::from_u128(3),
        machine_id: Uuid::from_u128(4),
        machine_name: Some("machine".into()),
        machine_pool: Some("organisation".into()),
        slot: 0,
        release: 2,
        state: "running".into(),
        placed_at: now - Duration::seconds(60),
        observed_state: Some("running".into()),
        ready: Some(true),
        ready_since: Some(now - Duration::seconds(10)),
        restarts: Some(0),
        last_exit_code: None,
        reason: None,
        observed_at: Some(now),
        last_seen_at: Some(now),
    }
}

#[test]
fn compensation_reverses_started_services_without_starting_waiting_dependents() {
    let mut op = operation(Step::Applying, 1);
    reverse_attempted(&mut op);
    assert_eq!(op.order, vec!["worker", "database"]);
    let mut waiting = operation(Step::Pending, 1);
    reverse_attempted(&mut waiting);
    assert_eq!(waiting.order, vec!["database"]);
    let mut first = operation(Step::Pending, 0);
    reverse_attempted(&mut first);
    assert!(first.order.is_empty());
}

#[test]
fn compensation_includes_a_removal_that_has_started_draining() {
    let mut op = operation(Step::Stopping, 0);
    reverse_attempted(&mut op);
    assert_eq!(op.order, vec!["database"]);
}

#[test]
fn stateless_recovery_waits_for_both_unreachable_and_reschedule_thresholds() {
    let now = DateTime::from_timestamp(1_000, 0).unwrap();
    assert!(!recovery_due(None, now, 0));
    assert!(!recovery_due(Some(now - Duration::seconds(30)), now, 0));
    assert!(recovery_due(Some(now - Duration::seconds(31)), now, 0));
    assert!(!recovery_due(Some(now - Duration::seconds(59)), now, 60));
    assert!(recovery_due(Some(now - Duration::seconds(60)), now, 60));
    assert!(!recovery_due(Some(now + Duration::seconds(1)), now, 0));
}

#[test]
fn dependency_readiness_requires_the_target_release_and_full_minimum_ready_duration() {
    let now = DateTime::from_timestamp(1_000, 0).unwrap();
    let mut row = replica(now);
    assert!(replica_ready(&row, 2, 10, now, Some(now)));
    assert!(!replica_ready(&row, 1, 10, now, Some(now)));
    row.ready_since = Some(now - Duration::seconds(9));
    assert!(!replica_ready(&row, 2, 10, now, Some(now)));
    row.ready_since = Some(now - Duration::seconds(10));
    row.state = "draining".into();
    assert!(!replica_ready(&row, 2, 10, now, Some(now)));
}

#[test]
fn stale_machine_observations_do_not_unlock_dependents() {
    let now = DateTime::from_timestamp(1_000, 0).unwrap();
    let row = replica(now);
    assert!(!replica_ready(
        &row,
        2,
        10,
        now,
        Some(now - Duration::seconds(31))
    ));
    assert!(!replica_ready(&row, 2, 10, now, None));
}

#[test]
fn a_ready_replacement_does_not_finish_while_an_old_generation_is_still_draining() {
    let now = DateTime::from_timestamp(1_000, 0).unwrap();
    let replacement = replica(now);
    let mut old = replica(now);
    old.replica_id = Uuid::from_u128(5);
    old.release = 1;
    old.state = "draining".into();
    old.observed_state = Some("exited".into());
    let mut rows = vec![replacement, old];
    assert!(!replicas_ready(&rows, 2, (1, 10), (now, true), |seen| seen));
    rows.pop();
    assert!(replicas_ready(&rows, 2, (1, 10), (now, true), |seen| seen));
}
