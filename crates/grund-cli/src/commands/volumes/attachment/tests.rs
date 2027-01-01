use clap::Parser;

use super::{AttachArgs, attach_request};

#[derive(Parser)]
struct Line {
    #[command(flatten)]
    args: AttachArgs,
}

fn parsed(words: &[&str]) -> AttachArgs {
    let words = ["attach"].iter().chain(words).copied();
    Line::try_parse_from(words).expect("arguments parse").args
}

#[test]
fn an_organisation_volume_is_attached_to_a_stack_service_mount() {
    let words = [
        "shop-data",
        "--stack",
        "shop",
        "--service",
        "db",
        "--mount",
        "data",
    ];
    let sent = attach_request("acme", parsed(&words)).expect("organisation form");
    assert_eq!(sent["volume"], "shop-data");
    assert_eq!(
        (&sent["stack"], &sent["service"], &sent["mount"]),
        (&"shop".into(), &"db".into(), &"data".into())
    );
    assert_eq!(sent["path"], "");
    assert!(
        sent["idempotencyKey"]
            .as_str()
            .is_some_and(|key| !key.is_empty())
    );
}

#[test]
fn attaching_to_a_stack_needs_its_service_and_mount() {
    for words in [
        &["shop-data", "--service", "db", "--mount", "data"][..],
        &["shop-data", "--stack", "shop", "--mount", "data"],
        &["shop-data", "--stack", "shop", "--service", "db"],
    ] {
        assert!(attach_request("acme", parsed(words)).is_err(), "{words:?}");
    }
}
