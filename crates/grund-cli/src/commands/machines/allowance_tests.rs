use super::allowance_label;

#[test]
fn every_reported_allowance_source_has_a_label_and_unknown_ones_are_unavailable() {
    for (source, label) in [
        ("billing_pending", "Billing pending"),
        ("waiting_for_billing", "Waiting for billing"),
        ("needs_plan", "Needs a plan"),
        ("rental", "Purchased rental allowance"),
        ("unbilled", "Included"),
        ("subscription", "Subscription"),
    ] {
        assert_eq!(allowance_label(Some(source)), label);
    }
    assert_eq!(allowance_label(Some("future_source")), "Not available");
    assert_eq!(allowance_label(None), "Not available");
}
