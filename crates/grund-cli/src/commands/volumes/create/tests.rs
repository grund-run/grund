use clap::Parser;
use serde_json::json;

use super::{CreateArgs, request};

#[derive(Parser)]
struct Line {
    #[command(flatten)]
    args: CreateArgs,
}

fn parsed(words: &[&str]) -> CreateArgs {
    let words = ["create"].iter().chain(words).copied();
    Line::try_parse_from(words).expect("arguments parse").args
}

#[test]
fn an_organisation_volume_names_its_machine_and_reclaim() {
    let args = parsed(&[
        "shop-data",
        "--machine",
        "box",
        "--reclaim",
        "delete",
        "--idempotency-key",
        "k",
    ]);
    let sent = request("acme", args).expect("organisation form");
    assert_eq!(sent["volume"], "shop-data");
    assert_eq!(sent["machine"], "box");
    assert_eq!(sent["reclaim"], "delete");
    assert_eq!(sent["idempotencyKey"], "k");
    assert!(sent.get("app").is_none());
}

#[test]
fn an_app_volume_keeps_its_path_and_size() {
    let args = parsed(&["photos", "data", "--path", "/data", "--size-gib", "4"]);
    let sent = request("acme", args).expect("app form");
    assert_eq!(sent["app"], "photos");
    assert_eq!(sent["name"], "data");
    assert_eq!(sent["sizeGib"], json!(4));
    assert!(sent.get("machine").is_none());
}

#[test]
fn the_forms_refuse_each_others_flags() {
    for words in [
        &["shop-data"][..],
        &["shop-data", "--machine", "box", "--path", "/data"],
        &["photos", "data"],
        &["photos", "data", "--path", "/data", "--machine", "box"],
    ] {
        assert!(request("acme", parsed(words)).is_err(), "{words:?}");
    }
}
