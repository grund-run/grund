//! How `grund machines offers` names the source of a hosted allowance.

/// The display label for an allowance source the server reports. Unknown
/// sources read as unavailable, so a newer server never shows a raw code.
pub fn allowance_label(source: Option<&str>) -> &'static str {
    match source {
        Some("billing_pending") => "Billing pending",
        Some("waiting_for_billing") => "Waiting for billing",
        Some("allowance_disabled") => "Hosted machines are turned off for this organisation",
        Some("needs_plan") => "Needs a plan",
        Some("rental") => "Purchased rental allowance",
        Some("unbilled") => "Included",
        Some("subscription") => "Subscription",
        _ => "Not available",
    }
}

#[cfg(test)]
#[path = "allowance_tests.rs"]
mod tests;
