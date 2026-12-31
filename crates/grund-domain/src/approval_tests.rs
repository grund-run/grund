use chrono::{DateTime, Utc};
use grund_config::names::Username;
use mire::AggregateRoot;
use uuid::Uuid;

use crate::{
    account::{Account, AccountCommand, AccountStatus, RegistrationMethod},
    removal::Removal,
};

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn requested() -> AggregateRoot<Account> {
    let mut root = AggregateRoot::<Account>::new("a");
    root.execute(AccountCommand::Register {
        username: Username::parse("asdfghjkl").unwrap(),
        organisation_id: Uuid::nil(),
        method: RegistrationMethod::Password,
        at: at(),
    })
    .unwrap();
    root.execute(AccountCommand::RequestApproval { at: at() })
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
    root.execute(AccountCommand::Approve {
        by: admin,
        at: at(),
    })
    .unwrap();
    root.execute(AccountCommand::Approve {
        by: admin,
        at: at(),
    })
    .unwrap();
    assert_eq!(root.pending_count(), 3, "approved once");
    assert!(!root.state.awaiting_approval);
}

#[test]
fn a_confirmed_account_is_never_put_back_to_wait() {
    let mut root = requested();
    root.execute(AccountCommand::Approve { by: None, at: at() })
        .unwrap();
    root.execute(AccountCommand::VerifyEmail {
        email_digest: "d".into(),
        at: at(),
    })
    .unwrap();
    root.execute(AccountCommand::RequestApproval { at: at() })
        .unwrap();
    assert_eq!(root.pending_count(), 4, "no second request");
    assert!(!root.state.awaiting_approval);
}

#[test]
fn a_waiting_request_is_rejected_or_expires() {
    for reason in [Removal::Rejected, Removal::Expired] {
        let mut root = requested();
        root.execute(remove(reason)).unwrap();
        assert_eq!(root.state.status, AccountStatus::Removed);
    }
}

#[test]
fn an_accepted_request_is_no_longer_rejected() {
    let mut root = requested();
    root.execute(AccountCommand::Approve { by: None, at: at() })
        .unwrap();
    for reason in [Removal::Rejected, Removal::Expired] {
        root.execute(remove(reason)).unwrap();
    }
    assert_eq!(root.state.status, AccountStatus::Active);
    root.execute(remove(Removal::Unconfirmed)).unwrap();
    assert_eq!(
        root.state.status,
        AccountStatus::Removed,
        "unconfirmed after acceptance"
    );
}

#[test]
fn approval_events_serialise_with_a_type_tag() {
    let event = crate::account::AccountEvent::Approved {
        approved_by: None,
        approved_at: at(),
    };
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["type"], "approved");
    let old: Account = serde_json::from_value(serde_json::json!({
        "status": "Active", "username": "asdfghjkl", "organisation_id": null,
        "verified_email_digest": null, "identities": [], "password_changes": 0
    }))
    .unwrap();
    assert!(
        !old.awaiting_approval,
        "a snapshot from before reads as not waiting"
    );
}
