use chrono::{Duration, TimeZone, Utc};
use grund_domain::volume::{Reclaim, VolumeCommand};
use grund_store::{volume_resources::OrganisationVolume, volumes::VolumeRow};
use uuid::Uuid;

use super::{Change, command};
use crate::services::volumes::VolumesError;

pub(crate) fn volume(lifecycle: &str) -> OrganisationVolume {
    let at = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    OrganisationVolume {
        row: VolumeRow {
            organisation_id: Uuid::now_v7(),
            app_id: Uuid::now_v7(),
            volume_id: Uuid::now_v7(),
            name: "data".into(),
            path: "/data".into(),
            source: None,
            size_gib: None,
            backup: false,
            machine_id: None,
            slot: None,
            detachment_pending: false,
            status: "attached".into(),
            lost_host_id: None,
            lost_host_name: None,
            lost_at: None,
            lost_snapshot_id: None,
            empty_replacement_accepted: false,
            purge_after: None,
            measured_bytes: None,
            measured_at: None,
            created_at: at,
            deleted_at: None,
            stream_version: 3,
            custody_app_id: Uuid::now_v7(),
            volume_name: Some("shop-db-data".into()),
            reclaim: "retain".into(),
            claim_state: "claimed".into(),
            stack_id: Some(Uuid::now_v7()),
            service: Some("db".into()),
        },
        lifecycle: lifecycle.into(),
        app_name: Some("shop-db".into()),
        stack_name: Some("shop".into()),
        claim_service: Some("db".into()),
    }
}

#[test]
fn a_claimed_volume_is_neither_freed_nor_deleted_and_names_its_claim() {
    let at = Utc::now();
    let claimed = volume("attached");
    for change in [Change::Free, Change::Delete] {
        match command(&claimed, change, at, Duration::days(7)) {
            Err(VolumesError::Claimed { holder }) => {
                assert_eq!(holder, "service db of stack shop")
            }
            other => panic!("{change:?} of a claimed volume: {other:?}"),
        }
    }
    let app = OrganisationVolume {
        stack_name: None,
        ..volume("attached")
    };
    assert!(matches!(
        command(&app, Change::Delete, at, Duration::days(7)),
        Err(VolumesError::Claimed { holder }) if holder == "app shop-db"
    ));
    assert!(matches!(
        command(
            &claimed,
            Change::Reclaim(Reclaim::Delete),
            at,
            Duration::days(7)
        ),
        Ok(VolumeCommand::SetReclaim {
            reclaim: Reclaim::Delete,
            ..
        })
    ));
}

#[test]
fn a_released_volume_is_freed_or_deleted_after_the_window() {
    let (at, window) = (Utc::now(), Duration::days(7));
    let released = volume("released");
    assert!(matches!(
        command(&released, Change::Free, at, window),
        Ok(VolumeCommand::Free { .. })
    ));
    match command(&released, Change::Delete, at, window) {
        Ok(VolumeCommand::Delete {
            at: requested,
            purge_after,
        }) => assert_eq!((requested, purge_after), (at, at + window)),
        other => panic!("delete of a released volume: {other:?}"),
    }
    assert!(matches!(
        command(&volume("deleting"), Change::Restore, at, window),
        Ok(VolumeCommand::Restore { .. })
    ));
}
