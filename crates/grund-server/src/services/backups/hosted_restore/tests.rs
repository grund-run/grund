use grund_store::volumes::VolumeRow;
use uuid::Uuid;

use super::restorable;
use crate::services::backups::BackupError;

#[test]
fn a_hosted_volume_is_restored_by_the_app_that_holds_its_custody() {
    let creator = Uuid::from_u128(1);
    let point = Some(Uuid::from_u128(9));
    let source = VolumeRow {
        app_id: creator,
        custody_app_id: creator,
        backup: true,
        status: "attached".into(),
        size_gib: Some(8),
        ..VolumeRow::default()
    };
    assert_eq!(
        restorable(&source, creator, point).unwrap(),
        Uuid::from_u128(9)
    );
    let consumer = Uuid::from_u128(2);
    let claimed = VolumeRow {
        app_id: consumer,
        ..source.clone()
    };
    let refused = restorable(&claimed, consumer, point);
    assert!(
        matches!(&refused, Err(BackupError::Invalid(message)) if message.contains("another app created")),
        "{refused:?}"
    );
    assert!(matches!(
        restorable(&source, creator, None),
        Err(BackupError::Invalid(_))
    ));
    let unbacked = VolumeRow {
        backup: false,
        ..source
    };
    assert!(matches!(
        restorable(&unbacked, creator, point),
        Err(BackupError::Ineligible)
    ));
}
