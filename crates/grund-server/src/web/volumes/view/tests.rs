use chrono::{TimeZone, Utc};
use grund_domain::volume::Reclaim;

use super::item;
use crate::services::volumes::resources::Change;
use crate::services::volumes::resources::tests::volume;
use crate::web::volumes::acts::{allowed, change};

fn changes(lifecycle: &str, role: &str) -> Vec<&'static str> {
    item(&volume(lifecycle), role)
        .actions
        .iter()
        .map(|act| act.change)
        .collect()
}

#[test]
fn an_attached_volume_changes_its_reclaim_is_detached_from_its_stack_and_names_its_claim() {
    let attached = item(&volume("attached"), "admin");
    assert_eq!(attached.name, "shop-db-data");
    assert_eq!(attached.version, "3");
    assert_eq!(attached.claim, "Used by service db of stack shop");
    assert_eq!((attached.label, attached.tone), ("Attached", "ok"));
    assert_eq!(changes("attached", "owner"), ["reclaim-delete", "detach"]);
}

#[test]
fn a_released_volume_is_freed_or_deleted_and_an_available_one_deleted() {
    assert_eq!(
        changes("released", "admin"),
        ["reclaim-delete", "free", "delete"]
    );
    assert_eq!(changes("available", "owner"), ["reclaim-delete", "delete"]);
    let released = item(&volume("released"), "owner");
    assert_eq!(released.claim, "Last used by service db of stack shop");
    let mut available = volume("available");
    (
        available.stack_name,
        available.claim_service,
        available.app_name,
    ) = (None, None, None);
    available.row.reclaim = "delete".into();
    let available = item(&available, "owner");
    assert_eq!(available.claim, "Not claimed");
    assert_eq!(available.actions[0].change, "retain");
}

#[test]
fn members_change_nothing_and_only_owners_undelete() {
    for lifecycle in ["attached", "released", "available", "deleting"] {
        assert!(changes(lifecycle, "member").is_empty());
    }
    assert!(changes("deleting", "admin").is_empty());
    assert_eq!(changes("deleting", "owner"), ["restore"]);
    assert!(allowed(Change::Restore, "owner"));
    assert!(!allowed(Change::Restore, "admin"));
    assert!(allowed(Change::Free, "admin"));
    assert!(!allowed(Change::Delete, "member"));
}

#[test]
fn the_detail_names_reclaim_size_backups_and_the_purge() {
    let mut deleting = volume("deleting");
    deleting.row.size_gib = Some(20);
    deleting.row.backup = true;
    deleting.row.purge_after = Some(Utc.with_ymd_and_hms(2027, 1, 8, 9, 30, 0).unwrap());
    assert_eq!(
        item(&deleting, "owner").detail,
        "reclaim: retain · 20 GiB · backups paused: not attached · purged after 8 Jan 2027 09:30 UTC"
    );
    let mut attached = volume("attached");
    attached.row.backup = true;
    assert_eq!(
        item(&attached, "owner").detail,
        "reclaim: retain · backed up"
    );
}

#[test]
fn a_change_is_parsed_from_its_form_value() {
    assert_eq!(change("free"), Some(Change::Free));
    assert_eq!(change("retain"), Some(Change::Reclaim(Reclaim::Retain)));
    assert_eq!(
        change("reclaim-delete"),
        Some(Change::Reclaim(Reclaim::Delete))
    );
    assert_eq!(change("delete"), Some(Change::Delete));
    assert_eq!(change("restore"), Some(Change::Restore));
    assert_eq!(change("purge"), None);
}
