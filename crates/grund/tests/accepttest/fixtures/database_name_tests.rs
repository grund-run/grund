use std::time::Duration;

use super::database_name::{SWEEP_AFTER, age, fresh_name, sweepable};

const NOW: u64 = 1_800_000_000;

#[test]
fn a_fresh_name_carries_its_creation_time() {
    let name = fresh_name("grund", NOW - 90, "0a1b2c");
    assert_eq!(name, format!("grund_accept_{}_0a1b2c", NOW - 90));
    assert_eq!(age("grund", &name, NOW), Some(Duration::from_secs(90)));
}

#[test]
fn a_name_from_the_future_is_age_zero() {
    let name = fresh_name("grund", NOW + 60, "ff");
    assert_eq!(age("grund", &name, NOW), Some(Duration::ZERO));
}

#[test]
fn only_names_over_an_hour_old_are_sweepable() {
    let old = fresh_name("grund", NOW - SWEEP_AFTER.as_secs(), "aa");
    let young = fresh_name("grund", NOW - SWEEP_AFTER.as_secs() + 1, "aa");
    assert!(sweepable("grund", &old, NOW));
    assert!(!sweepable("grund", &young, NOW));
}

#[test]
fn the_sweep_never_touches_names_outside_the_prefix() {
    let old = NOW - 10 * SWEEP_AFTER.as_secs();
    for name in [
        "grund".to_string(),
        "postgres".to_string(),
        format!("fleet_accept_{old}_aa"),
        format!("xgrund_accept_{old}_aa"),
        format!("grund_accepted_{old}_aa"),
        format!("grund_accept_{old}"),
        format!("grund_accept_{old}_"),
        "grund_accept__aa".to_string(),
        format!("grund_accept_{old}_AA"),
        format!("grund_accept_{old}_aa\"; DROP DATABASE grund; --"),
        "grund_accept_0a1b2c3d4e5f".to_string(),
    ] {
        assert_eq!(age("grund", &name, NOW), None, "{name}");
        assert!(!sweepable("grund", &name, NOW), "{name}");
    }
}
