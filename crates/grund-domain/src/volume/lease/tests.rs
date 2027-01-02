use chrono::Duration;
use mire::{Aggregate, Command};
use uuid::Uuid;

use super::super::{VolumeCommand, VolumeEvent, VolumeStatus};
use super::*;

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn copy() -> Volume {
    let mut volume = Volume::default();
    volume.apply(&VolumeEvent::Requested {
        organisation_id: Uuid::from_u128(1),
        app_id: Uuid::from_u128(5),
        name: "data".into(),
        path: "/data".into(),
        source: None,
        backup: false,
        size_gib: None,
        requested_at: at(),
    });
    volume
}

fn lease_until(hours: i64) -> Lease {
    Lease {
        source_volume_id: Uuid::from_u128(2),
        snapshot_id: "a".repeat(64),
        stack: "rehearsal".into(),
        expires_at: at() + Duration::hours(hours),
        actor: Uuid::from_u128(7),
    }
}

fn decide(volume: &mut Volume, lease: Lease) -> Result<usize, VolumeError> {
    let events = VolumeCommand::Lease { lease, at: at() }.handle(volume)?;
    for event in &events {
        volume.apply(event);
    }
    Ok(events.len())
}

#[test]
fn a_lease_is_recorded_renewed_and_repeated_without_a_second_event() {
    let mut volume = copy();
    assert_eq!(decide(&mut volume, lease_until(24)).unwrap(), 1);
    assert_eq!(volume.lease, Some(lease_until(24)));
    assert_eq!(decide(&mut volume, lease_until(24)).unwrap(), 0);
    assert_eq!(decide(&mut volume, lease_until(48)).unwrap(), 1);
    assert_eq!(volume.lease.unwrap().expires_at, at() + Duration::hours(48));
}

#[test]
fn a_renewal_keeps_the_source_point_and_stack() {
    let mut volume = copy();
    decide(&mut volume, lease_until(24)).unwrap();
    for changed in [
        Lease {
            stack: "production".into(),
            ..lease_until(24)
        },
        Lease {
            snapshot_id: "b".repeat(64),
            ..lease_until(24)
        },
        Lease {
            source_volume_id: Uuid::from_u128(3),
            ..lease_until(24)
        },
    ] {
        assert!(matches!(
            decide(&mut volume, changed),
            Err(VolumeError::LeaseChanged)
        ));
    }
}

#[test]
fn an_expiry_in_the_past_or_a_deleting_copy_is_refused() {
    let mut volume = copy();
    assert!(matches!(
        decide(&mut volume, lease_until(-1)),
        Err(VolumeError::LeaseExpired)
    ));
    assert_eq!(decide(&mut volume, lease_until(0)).unwrap(), 1);
    volume.status = Some(VolumeStatus::PendingDeletion);
    assert!(matches!(
        decide(&mut volume, lease_until(1)),
        Err(VolumeError::Deleting)
    ));
    assert!(matches!(
        decide(&mut Volume::default(), lease_until(1)),
        Err(VolumeError::NotFound)
    ));
}
