use super::*;
use crate::error::Code;

#[test]
fn the_app_list_shows_each_member_beside_its_stack_and_service() {
    let listed = json!({"apps": [
        {"name": "sabuhs2me7sonlzb3v3h4b3cw72", "stack": "shop", "service": "web", "currentRelease": 4, "settings": {"copies": 1}},
        {"name": "shop-postgres-a91c", "stack": "shop", "service": "postgres", "currentRelease": 1, "settings": {"copies": 1}},
        {"name": "blog", "currentRelease": 2, "settings": {"copies": 1}},
    ]});
    assert_eq!(
        Output::table(listed, "/apps", APPS).render(crate::output::Format::Text),
        "NAME                         STACK  SERVICE   RELEASE  COPIES  ROLLOUT\n\
         sabuhs2me7sonlzb3v3h4b3cw72  shop   web       4        1\n\
         shop-postgres-a91c           shop   postgres  1        1\n\
         blog                                          2        1\n"
    );
}

#[test]
fn multiple_checked_updates_require_an_explicit_selection() {
    let update = json!({
        "state": "APP_UPDATE_STATE_AVAILABLE",
        "candidates": [
            {"reference": "example/app:1", "digest": "sha256:one"},
            {"reference": "example/app:2", "digest": "sha256:two"},
        ],
    });
    assert!(update_candidate(&update, "web", None, None).is_err());
    assert_eq!(
        update_candidate(&update, "web", Some("example/app:2"), None).unwrap()["digest"],
        "sha256:two"
    );
    assert_eq!(
        update_candidate(&update, "web", None, Some("sha256:one")).unwrap()["reference"],
        "example/app:1"
    );
    assert!(update_candidate(&update, "web", Some("example/app:1"), Some("sha256:two")).is_err());
}

#[test]
fn a_single_checked_update_can_be_selected_without_a_flag() {
    let update = json!({
        "state": "APP_UPDATE_STATE_AVAILABLE",
        "candidates": [{"reference": "example/app:1", "digest": "sha256:one"}],
    });
    assert_eq!(
        update_candidate(&update, "web", None, None).unwrap(),
        &update["candidates"][0]
    );
    assert!(update_candidate(&update, "web", Some("example/app:2"), None).is_err());
    assert!(update_candidate(&update, "web", None, Some("sha256:two")).is_err());
}

#[test]
fn a_reference_shared_by_candidates_still_requires_a_content_choice() {
    let update = json!({
        "state": "APP_UPDATE_STATE_AVAILABLE",
        "candidates": [
            {"reference": "example/app:1", "digest": "sha256:one"},
            {"reference": "example/app:1", "digest": "sha256:two"},
        ],
    });
    assert!(update_candidate(&update, "web", Some("example/app:1"), None).is_err());
    assert_eq!(
        update_candidate(&update, "web", Some("example/app:1"), Some("sha256:two")).unwrap()["digest"],
        "sha256:two"
    );
}

#[test]
fn unavailable_checks_never_apply_leftover_candidates() {
    for state in [
        "APP_UPDATE_STATE_NOT_CHECKED",
        "APP_UPDATE_STATE_CURRENT",
        "APP_UPDATE_STATE_PINNED",
        "APP_UPDATE_STATE_ERROR",
    ] {
        let update = json!({
            "state": state,
            "candidates": [{"reference": "example/app:1", "digest": "sha256:one"}],
        });
        assert_eq!(
            update_candidate(&update, "web", None, None)
                .unwrap_err()
                .code,
            Code::Conflict
        );
    }
}

#[test]
fn a_port_is_name_number_and_protocol() {
    assert_eq!(
        port("web=8080/h2c", &["web".into()]).unwrap(),
        json!({"name": "web", "port": 8080, "protocol": "PROTOCOL_H2C", "public": true})
    );
    assert_eq!(
        port("8080", &[]).unwrap(),
        json!({"name": "http", "port": 8080, "protocol": "PROTOCOL_HTTP"})
    );
    assert!(port("web=0", &[]).is_err());
    assert!(port("web=80/udp", &[]).is_err());
}

#[test]
fn env_is_set_and_unset_by_name_keeping_the_rest() {
    let mut spec =
        json!({"image": "x", "env": [{"name": "A", "value": "1"}, {"name": "B", "value": "2"}]});
    edit_spec(
        &mut spec,
        &SetItem::Env {
            set: vec!["A=9".into(), "C=3".into()],
            unset: vec!["B".into()],
        },
    )
    .unwrap();
    assert_eq!(
        spec["env"],
        json!([{"name": "A", "value": "9"}, {"name": "C", "value": "3"}])
    );
}

#[test]
fn status_says_live_only_when_every_wanted_copy_of_the_current_release_is_ready() {
    let app = json!({
        "name": "web",
        "currentRelease": 2,
        "settings": {"copies": 2},
        "rollout": {"toRelease": 2, "state": "ROLLOUT_STATE_SUCCEEDED"},
        "replicas": [
            {"release": 2, "state": "REPLICA_STATE_RUNNING", "observed": {"ready": true}},
            {"release": 2, "state": "REPLICA_STATE_RUNNING", "observed": {"ready": false}},
        ],
    });
    assert_eq!(status(&app)["health"], "degraded");
    let mut both = app.clone();
    both["replicas"][1]["observed"]["ready"] = json!(true);
    assert_eq!(status(&both)["health"], "live");
    assert_eq!(status(&json!({"name": "new"}))["health"], "no_release");
}
