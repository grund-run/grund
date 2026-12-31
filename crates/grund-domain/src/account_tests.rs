use mire::{AggregateRoot, Command};

use super::*;

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn registered() -> AggregateRoot<Account> {
    let mut root = AggregateRoot::<Account>::new("a");
    root.execute(AccountCommand::Register {
        username: Username::parse("kasper").unwrap(),
        organisation_id: Uuid::nil(),
        method: RegistrationMethod::Password,
        at: at(),
    })
    .unwrap();
    root
}

#[test]
fn registering_twice_is_refused_and_records_nothing() {
    let mut root = registered();
    let error = root
        .execute(AccountCommand::Register {
            username: Username::parse("other").unwrap(),
            organisation_id: Uuid::nil(),
            method: RegistrationMethod::Password,
            at: at(),
        })
        .unwrap_err();
    assert_eq!(error, AccountError::AlreadyRegistered);
    assert_eq!(root.pending_count(), 1);
    assert_eq!(root.state.username.as_ref().unwrap().as_str(), "kasper");
}

#[test]
fn verifying_the_same_address_again_records_nothing() {
    let mut root = registered();
    let verify = || AccountCommand::VerifyEmail {
        email_digest: "d".into(),
        at: at(),
    };
    root.execute(verify()).unwrap();
    root.execute(verify()).unwrap();
    assert_eq!(root.pending_count(), 2);
    assert!(root.state.is_email_verified());
}

#[test]
fn nothing_but_registration_applies_to_an_account_that_does_not_exist() {
    let account = Account::default();
    let error = AccountCommand::ChangePassword {
        reason: PasswordChangeReason::Reset,
        at: at(),
    }
    .handle(&account)
    .unwrap_err();
    assert_eq!(error, AccountError::NotFound);
}

#[test]
fn linking_the_same_identity_twice_links_it_once() {
    let mut root = registered();
    let id = Uuid::now_v7();
    for _ in 0..2 {
        root.execute(AccountCommand::LinkIdentity {
            provider: "github".into(),
            identity_id: id,
            at: at(),
        })
        .unwrap();
    }
    assert_eq!(root.state.identities.len(), 1);
    assert_eq!(root.pending_count(), 2);
}

#[test]
fn the_state_round_trips_as_its_own_snapshot() {
    let mut root = registered();
    root.execute(AccountCommand::VerifyEmail {
        email_digest: "d".into(),
        at: at(),
    })
    .unwrap();
    let json = serde_json::to_value(&root.state).unwrap();
    let back: Account = serde_json::from_value(json).unwrap();
    assert_eq!(back, root.state);
}

#[test]
fn events_serialise_with_a_type_tag_and_no_address() {
    let event = AccountEvent::EmailVerified {
        email_digest: "abc".into(),
        verified_at: at(),
    };
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["type"], "email_verified");
    assert!(!json.to_string().contains('@'));
}
