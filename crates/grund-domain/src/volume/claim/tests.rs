use super::super::{VolumeCommand, VolumeEvent};
use super::*;
use mire::{Aggregate, Command};

mod guards;
use uuid::Uuid;

pub(super) fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

pub(super) fn decide(volume: &mut Volume, command: VolumeCommand) -> Result<usize, VolumeError> {
    let events = command.handle(volume)?;
    for event in &events {
        volume.apply(event);
    }
    Ok(events.len())
}

pub(super) fn claim_of(app: u128, mount: &str) -> Claim {
    Claim {
        app_id: Uuid::from_u128(app),
        stack_id: Some(Uuid::from_u128(9)),
        service: Some("db".into()),
        mount: mount.into(),
        path: "/data".into(),
    }
}

pub(super) fn requested() -> Volume {
    let mut volume = Volume::default();
    volume.apply(&VolumeEvent::Requested {
        organisation_id: Uuid::from_u128(1),
        app_id: Uuid::from_u128(2),
        name: "data".into(),
        path: "/data".into(),
        source: None,
        backup: false,
        size_gib: None,
        requested_at: at(),
    });
    volume.apply(&VolumeEvent::Attached {
        machine_id: Uuid::from_u128(3),
        path: "/data".into(),
        attached_at: at(),
    });
    volume
}

#[test]
fn a_historic_request_is_a_claim_by_its_app_and_retains_by_default() {
    let volume = requested();
    assert_eq!(volume.lifecycle(), Lifecycle::Attached);
    assert_eq!(volume.reclaim, Reclaim::Retain);
    let claim = volume.claim().unwrap();
    assert_eq!(
        (claim.app_id, claim.mount.as_str()),
        (Uuid::from_u128(2), "data")
    );
}

#[test]
fn replaying_claim_history_preserves_placement_and_custody() {
    let mut volume = requested();
    let custody = volume.custody_app_id;
    let history = serde_json::json!([
        {"type": "named", "name": "shop-db-data", "named_at": at()},
        {"type": "reclaim_set", "reclaim": "delete", "set_at": at()},
        {"type": "unclaimed", "reason": "service_removed", "unclaimed_at": at()},
        {"type": "freed", "freed_at": at()},
        {"type": "claimed", "claimed_at": at(), "claim": {
            "app_id": Uuid::from_u128(5), "mount": "pgdata", "path": "/data"
        }}
    ]);
    for event in serde_json::from_value::<Vec<VolumeEvent>>(history).unwrap() {
        volume.apply(&event);
    }
    assert_eq!(volume.volume_name.as_deref(), Some("shop-db-data"));
    assert_eq!(volume.reclaim, Reclaim::Delete);
    assert_eq!(volume.app_id, Some(Uuid::from_u128(5)));
    assert_eq!(volume.name, "pgdata");
    assert_eq!(volume.last_claim, None);
    assert_eq!(volume.machine_id, Some(Uuid::from_u128(3)));
    assert_eq!(volume.custody_app_id, custody);
}

#[test]
fn a_name_is_given_once_and_never_changes() {
    let mut volume = requested();
    let name = |name: &str| VolumeCommand::Name {
        name: name.into(),
        at: at(),
    };
    assert_eq!(decide(&mut volume, name("shop-db-data")).unwrap(), 1);
    assert_eq!(decide(&mut volume, name("shop-db-data")).unwrap(), 0);
    assert!(matches!(
        decide(&mut volume, name("other")),
        Err(VolumeError::Renamed)
    ));
    assert!(matches!(
        decide(&mut Volume::default(), name("Not-A-Label")),
        Err(VolumeError::InvalidName)
    ));
}

#[test]
fn ending_a_claim_releases_the_volume_and_only_its_app_or_a_free_claim_takes_it() {
    let mut volume = requested();
    let other = || VolumeCommand::Claim {
        claim: claim_of(5, "data"),
        at: at(),
    };
    assert!(matches!(
        decide(&mut volume, other()),
        Err(VolumeError::Claimed)
    ));
    let unclaim = || VolumeCommand::Unclaim {
        reason: Unclaim::ServiceRemoved,
        at: at(),
    };
    assert_eq!(decide(&mut volume, unclaim()).unwrap(), 1);
    assert_eq!(decide(&mut volume, unclaim()).unwrap(), 0);
    assert_eq!(volume.lifecycle(), Lifecycle::Released);
    assert_eq!(
        volume.status,
        Some(S::Available),
        "a directory is no longer mounted"
    );
    assert_eq!(
        volume.last_claim.as_ref().unwrap().app_id,
        Uuid::from_u128(2)
    );
    assert_eq!(decide(&mut volume, other()).unwrap(), 1);
    assert_eq!(volume.lifecycle(), Lifecycle::Attached);
    assert_eq!(
        decide(&mut volume, other()).unwrap(),
        0,
        "the same claim replays"
    );
    assert!(matches!(
        decide(&mut volume, VolumeCommand::Free { at: at() }),
        Err(VolumeError::Claimed)
    ));
}

#[test]
fn freeing_a_released_volume_makes_it_available() {
    let mut volume = requested();
    decide(
        &mut volume,
        VolumeCommand::Unclaim {
            reason: Unclaim::StackDeleted,
            at: at(),
        },
    )
    .unwrap();
    assert_eq!(
        decide(&mut volume, VolumeCommand::Free { at: at() }).unwrap(),
        1
    );
    assert_eq!(volume.lifecycle(), Lifecycle::Available);
    assert_eq!(
        decide(&mut volume, VolumeCommand::Free { at: at() }).unwrap(),
        0
    );
}
