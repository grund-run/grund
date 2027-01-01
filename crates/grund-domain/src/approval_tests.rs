use chrono::{DateTime, Utc};
use grund_config::names::Username;
use mire::Aggregate;
use uuid::Uuid;

use crate::{
    Scenario,
    account::{Account, AccountCommand, AccountEvent, AccountStatus, RegistrationMethod},
    removal::Removal,
};

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn requested() -> Scenario<Account> {
    let mut root = Scenario::<Account>::default();
    root.decide(AccountCommand::Register {
        username: Username::parse("asdfghjkl").unwrap(),
        organisation_id: Uuid::nil(),
        method: RegistrationMethod::Password,
        at: at(),
    })
    .unwrap();
    root.decide(AccountCommand::RequestApproval { at: at() })
        .unwrap();
    root
}

fn remove(reason: Removal) -> AccountCommand {
    AccountCommand::Remove { reason, at: at() }
}

#[test]
fn a_request_waits_until_it_is_approved_once() {
    let mut root = requested();
    assert!(root.state.awaiting_approval);
    let admin = Some(Uuid::now_v7());
    root.decide(AccountCommand::Approve {
        by: admin,
        at: at(),
    })
    .unwrap();
    root.decide(AccountCommand::Approve {
        by: admin,
        at: at(),
    })
    .unwrap();
    assert_eq!(root.event_count, 3, "approved once");
    assert!(!root.state.awaiting_approval);
}

#[test]
fn a_confirmed_account_is_never_put_back_to_wait() {
    let mut root = requested();
    root.decide(AccountCommand::Approve { by: None, at: at() })
        .unwrap();
    root.decide(AccountCommand::VerifyEmail {
        email_digest: "d".into(),
        at: at(),
    })
    .unwrap();
    root.decide(AccountCommand::RequestApproval { at: at() })
        .unwrap();
    assert_eq!(root.event_count, 4, "no second request");
    assert!(!root.state.awaiting_approval);
}

#[test]
fn a_waiting_request_is_rejected_or_expires() {
    for reason in [Removal::Rejected, Removal::Expired] {
        let mut root = requested();
        root.decide(remove(reason)).unwrap();
        assert_eq!(root.state.status, AccountStatus::Removed);
    }
}

#[test]
fn an_accepted_request_is_no_longer_rejected() {
    let mut root = requested();
    root.decide(AccountCommand::Approve { by: None, at: at() })
        .unwrap();
    for reason in [Removal::Rejected, Removal::Expired] {
        root.decide(remove(reason)).unwrap();
    }
    assert_eq!(root.state.status, AccountStatus::Active);
    root.decide(remove(Removal::Unconfirmed)).unwrap();
    assert_eq!(
        root.state.status,
        AccountStatus::Removed,
        "unconfirmed after acceptance"
    );
}

#[test]
fn approval_events_replay_from_a_snapshot_that_predates_approval() {
    let event = AccountEvent::Approved {
        approved_by: None,
        approved_at: at(),
    };
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["type"], "approved");
    let mut old: Account = serde_json::from_value(serde_json::json!({
        "status": "Active", "username": "asdfghjkl", "organisation_id": null,
        "verified_email_digest": null, "identities": [], "password_changes": 0
    }))
    .unwrap();
    assert!(
        !old.awaiting_approval,
        "a snapshot from before reads as not waiting"
    );
    let requested = serde_json::json!({"type": "approval_requested", "requested_at": at()});
    old.apply(&serde_json::from_value(requested).unwrap());
    assert!(old.awaiting_approval);
    old.apply(&serde_json::from_value(json).unwrap());
    assert!(!old.awaiting_approval);
}
