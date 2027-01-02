use super::*;
use crate::output::Format;

#[test]
fn an_unchanged_answer_reads_no_changes_instead_of_a_status() {
    let answer = json!({"unchanged": true,
        "stack": {"name": "shop", "revision": 7, "status": "ready", "version": "41"}});
    let output = unchanged(answer.clone()).expect("an unchanged answer");
    assert_eq!(
        output.render(Format::Text),
        "stack shop: no changes (revision 7)\n"
    );
    let json: Value = serde_json::from_str(&output.render(Format::Json)).unwrap();
    assert_eq!(json, answer, "--output json keeps the whole answer");
}

#[test]
fn a_recorded_deploy_keeps_its_status_output() {
    let deploying = json!({"stack": {"name": "shop", "revision": 8, "status": "deploying"}});
    assert!(unchanged(deploying).is_none());
    let explicit = json!({"unchanged": false, "stack": {"name": "shop"}});
    assert!(unchanged(explicit).is_none());
}
