use super::*;
use mire::Aggregate;

#[test]
fn the_custody_app_is_the_first_requesting_app_and_survives_a_snapshot() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let request = |app: u128| VolumeEvent::Requested {
        organisation_id: Uuid::nil(),
        app_id: Uuid::from_u128(app),
        name: "data".into(),
        path: "/data".into(),
        source: None,
        backup: false,
        size_gib: Some(1),
        requested_at: at,
    };
    let mut volume = Volume::default();
    volume.apply(&request(1));
    volume.apply(&request(2));
    assert_eq!(volume.custody_app_id, Some(Uuid::from_u128(1)));
    let snapshot: Volume = serde_json::from_value(serde_json::to_value(&volume).unwrap()).unwrap();
    assert_eq!(snapshot.custody_app_id, Some(Uuid::from_u128(1)));
    let older: Volume = serde_json::from_value(serde_json::json!({
        "name": "data", "path": "/data", "backup": false
    }))
    .unwrap();
    assert_eq!(older.custody_app_id, None);
}
