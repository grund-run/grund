use chrono::Utc;
use grund_config::app::spec::VolumeSpec;
use grund_domain::volume::VolumeCommand;
use grund_store::volumes::VolumeRow;
use uuid::Uuid;

use super::{restorable, target};
use crate::services::backups::BackupError;

fn hosted(creator: Uuid) -> VolumeRow {
    VolumeRow {
        app_id: creator,
        custody_app_id: creator,
        backup: true,
        status: "attached".into(),
        size_gib: Some(8),
        ..VolumeRow::default()
    }
}

#[test]
fn a_hosted_point_is_restorable_from_a_backed_up_live_volume() {
    let source = hosted(Uuid::from_u128(1));
    let point = Some(Uuid::from_u128(9));
    assert_eq!(restorable(&source, point).unwrap(), Uuid::from_u128(9));
    assert!(matches!(
        restorable(&source, None),
        Err(BackupError::Invalid(_))
    ));
    let unbacked = VolumeRow {
        backup: false,
        ..source
    };
    assert!(matches!(
        restorable(&unbacked, point),
        Err(BackupError::Ineligible)
    ));
}

#[test]
fn a_restore_target_shares_its_sources_custody_and_is_claimed_by_the_restoring_app() {
    let (creator, consumer) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let spec = VolumeSpec {
        name: "copy".into(),
        path: "/copy".into(),
        size_gib: Some(8),
        ..VolumeSpec::default()
    };
    let own = target(creator, &hosted(creator), &spec, Utc::now());
    assert!(matches!(&own[..], [VolumeCommand::Request { app_id, .. }] if *app_id == creator));
    let claimed = VolumeRow {
        app_id: consumer,
        ..hosted(creator)
    };
    let other = target(consumer, &claimed, &spec, Utc::now());
    match &other[..] {
        [
            VolumeCommand::Request { app_id, .. },
            VolumeCommand::Claim { claim, .. },
        ] => {
            assert_eq!(*app_id, creator, "requested in the source's custody");
            assert_eq!(claim.app_id, consumer);
            assert_eq!(
                (claim.mount.as_str(), claim.path.as_str()),
                ("copy", "/copy")
            );
        }
        other => panic!("{other:?}"),
    }
}
