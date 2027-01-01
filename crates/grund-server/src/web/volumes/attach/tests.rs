use super::{AttachPanel, refusal, unclaimed};
use crate::services::volumes::resources::tests::volume;
use crate::{
    services::{volume_attachment::MANAGED, volumes::VolumesError},
    web::volumes::{acts::actions, item},
};

#[test]
fn only_available_and_released_volumes_are_offered_for_attaching() {
    let items: Vec<_> = ["attached", "released", "available", "deleting"]
        .into_iter()
        .map(|lifecycle| item(&volume(lifecycle), "owner"))
        .collect();
    assert_eq!(unclaimed(&items).len(), 2);
}

#[test]
fn a_stack_claim_is_detached_and_each_refusal_has_its_code() {
    let names = |acts: Vec<_>| {
        acts.iter()
            .map(|act: &crate::web::volumes::Act| act.change)
            .collect::<Vec<_>>()
    };
    assert!(names(actions("attached", "retain", "admin", true)).contains(&"detach"));
    assert!(!names(actions("attached", "retain", "admin", false)).contains(&"detach"));
    assert!(names(actions("attached", "retain", "member", true)).is_empty());
    let code = |error| refusal(error).ok().unwrap();
    assert_eq!(code(VolumesError::Invalid(MANAGED.into())), "error=managed");
    assert_eq!(
        code(VolumesError::Invalid("edit the stack file".into())),
        "error=edit"
    );
    assert_eq!(
        code(VolumesError::Invalid("the stack has no service x".into())),
        "error=target"
    );
    assert_eq!(code(VolumesError::Conflict), "error=changed");
}

#[test]
fn the_panel_offers_each_volume_by_name_and_each_service_by_stack() {
    let panel = AttachPanel {
        volumes: vec!["shop-data".into()],
        services: vec![("hand/db".into(), "db in hand".into())],
    };
    assert_eq!(panel.volume_options(), [("shop-data", "shop-data")]);
    assert_eq!(panel.service_options(), [("hand/db", "db in hand")]);
}
