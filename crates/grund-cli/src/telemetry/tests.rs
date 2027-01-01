use std::{os::unix::process::ExitStatusExt, process::ExitStatus};

use super::child::error_type;
use crate::Standalone;

#[test]
fn recording_global_and_nested_flags_does_not_panic() {
    let telemetry = nospan::init_with_env(nospan::Config::new("grund", "test"), |_| None);
    let mut root = Standalone::root();
    let args = [
        "grund",
        "--instance",
        "https://x.invalid",
        "app",
        "list",
        "-o",
        "json",
    ];
    let matches = root
        .try_get_matches_from_mut(args)
        .expect("a valid command line");
    telemetry.record_matches(&root, &matches);
}

#[test]
fn a_child_is_classified_by_how_it_ended() {
    assert_eq!(error_type(Some(ExitStatus::from_raw(0))), None);
    assert_eq!(
        error_type(Some(ExitStatus::from_raw(3 << 8))).as_deref(),
        Some("exit_3")
    );
    assert_eq!(
        error_type(Some(ExitStatus::from_raw(9))).as_deref(),
        Some("signal_9")
    );
    assert_eq!(error_type(None).as_deref(), Some("spawn"));
}
