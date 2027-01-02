use super::*;

#[test]
fn a_lifetime_is_whole_minutes_hours_or_days_within_a_minute_and_a_week() {
    assert_eq!(ttl("24h"), Ok(86400));
    assert_eq!(ttl("90m"), Ok(5400));
    assert_eq!(ttl("7d"), Ok(604800));
    assert_eq!(ttl("1m"), Ok(60));
    for refused in ["30s", "8d", "169h", "0m", "h", "", "1.5h", "-1h", "24"] {
        assert!(ttl(refused).is_err(), "{refused}");
    }
}

#[test]
fn a_restore_names_its_source_stack_point_and_lifetime_and_defaults_the_rest() {
    let action = ScratchAction::Restore {
        volume: "shop-db-data".into(),
        stack: "shop-rehearsal".into(),
        name: None,
        point: Some("a".repeat(64)),
        ttl: 3600,
        idempotency_key: Some("k".into()),
        dry_run: true,
    };
    let (method, body) = request("acme", &action).unwrap();
    assert_eq!(method, "RestoreScratchCopy");
    assert_eq!(
        body,
        json!({"organisation": "acme", "volume": "shop-db-data", "stack": "shop-rehearsal",
            "name": "", "snapshotId": "a".repeat(64), "ttlSeconds": 3600, "idempotencyKey": "k"})
    );
    assert!(preview(&action));
    assert!(request("acme", &ScratchAction::List).is_none());
}

#[test]
fn renew_and_discard_address_the_copy_by_name() {
    let renew = ScratchAction::Renew {
        volume: "shop-db-copy".into(),
        ttl: 7200,
        dry_run: false,
    };
    assert_eq!(
        request("acme", &renew),
        Some((
            "RenewScratchCopy",
            json!({"organisation": "acme", "volume": "shop-db-copy", "ttlSeconds": 7200})
        ))
    );
    let discard = ScratchAction::Discard {
        volume: "shop-db-copy".into(),
        yes: true,
        dry_run: false,
    };
    assert_eq!(
        request("acme", &discard),
        Some((
            "DiscardScratchCopy",
            json!({"organisation": "acme", "volume": "shop-db-copy"})
        ))
    );
    assert!(!preview(&discard));
}
