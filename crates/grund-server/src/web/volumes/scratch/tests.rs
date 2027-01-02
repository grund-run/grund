use chrono::TimeZone;
use uuid::Uuid;

use super::*;

#[test]
fn a_copy_names_its_source_stack_and_expiry() {
    let at = chrono::Utc.with_ymd_and_hms(2027, 1, 3, 9, 30, 0).unwrap();
    let copy = Copy {
        organisation_id: Uuid::nil(),
        volume_id: Uuid::nil(),
        copy_name: "shop-db-copy".into(),
        source_volume_id: Uuid::nil(),
        source_name: "shop-db-data".into(),
        snapshot_id: "a".repeat(64),
        stack_name: "shop-rehearsal".into(),
        expires_at: at,
        leased_by: Uuid::nil(),
        leased_at: at,
        status: "available".into(),
        claim_state: "available".into(),
        claim_stack_id: None,
        machine_id: None,
        restore_status: Some("completed".into()),
    };
    assert_eq!(
        lease(&copy),
        "scratch copy of shop-db-data for stack shop-rehearsal, removed at 3 Jan 2027 09:30 UTC"
    );
}
