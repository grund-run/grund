use chrono::{DateTime, Utc};
use grund_config::names::Username;
use uuid::Uuid;

use crate::{
    Scenario,
    account::{Account, AccountCommand, AccountError, AccountStatus, RegistrationMethod},
    organisation::{Organisation, OrganisationCommand, OrganisationError, OrganisationKind, Role},
    removal::Removal,
};

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn account() -> Scenario<Account> {
    let mut root = Scenario::<Account>::default();
    root.decide(AccountCommand::Register {
        username: Username::parse("qwertyuiop").unwrap(),
        organisation_id: Uuid::nil(),
        method: RegistrationMethod::Password,
        at: at(),
    })
    .unwrap();
    root
}

fn organisation(owner: Uuid) -> Scenario<Organisation> {
    let mut root = Scenario::<Organisation>::default();
    root.decide(OrganisationCommand::Create {
        slug: Username::parse("qwertyuiop").unwrap(),
        kind: OrganisationKind::Personal,
        owner,
        at: at(),
    })
    .unwrap();
    root
}

#[test]
fn an_unconfirmed_account_is_removed_once() {
    let mut root = account();
    root.decide(AccountCommand::Remove {
        reason: Removal::Unconfirmed,
        at: at(),
    })
    .unwrap();
    assert_eq!(root.event_count, 2);
    assert_eq!(root.state.status, AccountStatus::Removed);
    let again = root.decide(AccountCommand::Remove {
        reason: Removal::Unconfirmed,
        at: at(),
    });
    assert_eq!(again.unwrap_err(), AccountError::NotFound);
}

#[test]
fn a_confirmed_account_is_not_removed_as_unconfirmed_but_by_the_operator() {
    let mut root = account();
    root.decide(AccountCommand::VerifyEmail {
        email_digest: "d".into(),
        at: at(),
    })
    .unwrap();
    root.decide(AccountCommand::Remove {
        reason: Removal::Unconfirmed,
        at: at(),
    })
    .unwrap();
    assert_eq!(root.event_count, 2, "nothing recorded");
    assert_eq!(root.state.status, AccountStatus::Active);
    let operator = AccountCommand::Remove {
        reason: Removal::Operator,
        at: at(),
    };
    root.decide(operator).unwrap();
    assert_eq!(root.state.status, AccountStatus::Removed);
}

#[test]
fn a_personal_organisation_is_removed_with_its_sole_owner() {
    let owner = Uuid::now_v7();
    let mut root = organisation(owner);
    root.decide(OrganisationCommand::Remove { owner, at: at() })
        .unwrap();
    assert!(root.state.deleted);
    assert!(root.state.members.is_empty());
    let again = root.decide(OrganisationCommand::Remove { owner, at: at() });
    assert_eq!(again.unwrap_err(), OrganisationError::NotFound);
}

#[test]
fn an_organisation_with_another_member_or_owner_is_not_removed() {
    let owner = Uuid::now_v7();
    let mut root = organisation(owner);
    root.decide(OrganisationCommand::Remove {
        owner: Uuid::now_v7(),
        at: at(),
    })
    .unwrap();
    assert!(!root.state.deleted, "someone else's sign-up");
    root.state.members.push(crate::organisation::Member {
        account_id: Uuid::now_v7(),
        role: Role::Member,
    });
    root.decide(OrganisationCommand::Remove { owner, at: at() })
        .unwrap();
    assert!(!root.state.deleted, "a second member keeps it");
}
