use std::time::Duration;

use chrono::Utc;
use grund_config::names::Username;
use grund_domain::{
    account::{Account, AccountCommand, AccountEvent, RegistrationMethod},
    organisation::OrganisationCommand,
};
use grund_store::eventing::Log;
use grund_store::{
    accounts, projections, sessions, throttle,
    tokens::{self, Purpose},
    work::Work,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn store(pool: &PgPool) -> Log {
    grund_store::migrate(pool).await.unwrap();
    Log::new(pool.clone())
}

fn name(prefix: &str) -> Username {
    Username::parse(&format!(
        "{prefix}-{}",
        &Uuid::now_v7().simple().to_string()[20..]
    ))
    .unwrap()
}

async fn registration<'a>(events: &'a Log, username: &Username) -> (Work<'a>, Uuid) {
    let account_id = Uuid::now_v7();
    let organisation_id = Uuid::now_v7();
    let mut work = Work::begin(events, Uuid::now_v7(), "test").await.unwrap();
    work.account(
        account_id,
        AccountCommand::Register {
            username: username.clone(),
            organisation_id,
            method: RegistrationMethod::Password,
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.organisation(
        organisation_id,
        OrganisationCommand::Create {
            kind: grund_domain::organisation::OrganisationKind::Personal,
            slug: username.clone(),
            owner: account_id,
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    (work, account_id)
}

async fn register(events: &Log, username: &Username) -> Uuid {
    let (mut work, account_id) = registration(events, username).await;
    let email = format!("{username}@example.com");
    accounts::insert_email(work.sql(), account_id, &email, &email)
        .await
        .unwrap();
    work.commit().await.unwrap();
    account_id
}

#[sqlx::test(migrations = false)]
async fn ownership_membership_audit_and_mail_commit_together_and_replay_does_not_duplicate_mail(
    pool: PgPool,
) {
    use grund_domain::organisation::Role;

    let events = store(&pool).await;
    let owner = register(&events, &name("old-owner")).await;
    let target = register(&events, &name("new-owner")).await;
    let organisation: Uuid =
        sqlx::query_scalar("SELECT organisation_id FROM grund_accounts WHERE account_id = $1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap();
    let operator_organisation = Uuid::now_v7();
    let actor = Uuid::now_v7();
    let command = OrganisationCommand::OperatorChangeOwnership {
        operator_organisation,
        organisation_id: organisation,
        actor,
        target,
        new_role: Some(Role::Owner),
        expected_role: None,
        reason: "Restore access".into(),
        at: Utc::now(),
    };
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.organisation(organisation, command.clone())
        .await
        .unwrap();
    drop(work);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM grund_operator_ownership_audit WHERE organisation_id = $1",
    )
    .bind(organisation)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 0);
    let membership_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM grund_memberships WHERE organisation_id = $1 AND account_id = $2",
    )
    .bind(organisation)
    .bind(target)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(membership_count, 0);
    let mail_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM grund_outbox WHERE kind = 'mail.ownership_changed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(mail_count, 0);

    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    let emitted = work.organisation(organisation, command).await.unwrap();
    work.commit().await.unwrap();
    let audit = grund_store::organisations::operator_ownership_history(&pool, organisation)
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor, actor);
    assert_eq!(audit[0].target, target);
    assert_eq!(audit[0].old_role, None);
    assert_eq!(audit[0].new_role.as_deref(), Some("owner"));
    assert_eq!(audit[0].reason, "Restore access");
    let mut connection = pool.acquire().await.unwrap();
    projections::apply_organisation(organisation, 3, &emitted[0], &mut connection)
        .await
        .unwrap();
    drop(connection);
    let recipients: Vec<String> = sqlx::query_scalar(
        "SELECT recipient FROM grund_outbox WHERE kind = 'mail.ownership_changed'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(recipients.len(), 2);
    for account in [owner, target] {
        let email: String =
            sqlx::query_scalar("SELECT email FROM grund_account_emails WHERE account_id = $1")
                .bind(account)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(recipients.contains(&email));
    }
}

#[sqlx::test(migrations = false)]
async fn racing_operator_demotions_cannot_remove_both_owners(pool: PgPool) {
    use grund_domain::organisation::Role;

    let events = store(&pool).await;
    let owner = register(&events, &name("first-owner")).await;
    let target = register(&events, &name("second-owner")).await;
    let organisation: Uuid =
        sqlx::query_scalar("SELECT organisation_id FROM grund_accounts WHERE account_id = $1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap();
    let operator_organisation = Uuid::now_v7();
    let command = |target, new_role, expected_role| OrganisationCommand::OperatorChangeOwnership {
        operator_organisation,
        organisation_id: organisation,
        actor: Uuid::now_v7(),
        target,
        new_role,
        expected_role,
        reason: "Support request".into(),
        at: Utc::now(),
    };
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.organisation(organisation, command(target, Some(Role::Owner), None))
        .await
        .unwrap();
    work.commit().await.unwrap();
    let demote = |account| {
        let command = command(account, Some(Role::Member), Some(Role::Owner));
        let events = &events;
        async move {
            let mut work = Work::begin(events, Uuid::now_v7(), "test").await.unwrap();
            work.organisation(organisation, command).await?;
            work.commit().await
        }
    };
    let (first, second) = tokio::join!(demote(owner), demote(target));
    assert_ne!(first.is_ok(), second.is_ok());
    let owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM grund_memberships WHERE organisation_id = $1 AND role = 'owner'",
    )
    .bind(organisation)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owners, 1);
    let history = grund_store::organisations::operator_ownership_history(&pool, organisation)
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].new_role.as_deref(), Some("member"));
    assert_eq!(history[1].new_role.as_deref(), Some("owner"));
}

#[sqlx::test(migrations = false)]
async fn a_registration_writes_the_account_its_organisation_and_the_owner_membership(pool: PgPool) {
    let events = store(&pool).await;
    let username = name("owner");
    let account_id = register(&events, &username).await;

    let mut connection = pool.acquire().await.unwrap();
    let viewer = accounts::viewer(&mut connection, account_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(viewer.username, username.as_str());
    assert_eq!(viewer.memberships.len(), 1);
    assert_eq!(viewer.memberships[0].slug, username.as_str());
    assert_eq!(viewer.memberships[0].role, "owner");
}

#[sqlx::test(migrations = false)]
async fn replaying_an_event_or_an_older_one_leaves_the_read_model_unchanged(pool: PgPool) {
    let events = store(&pool).await;
    let username = name("replay");
    let account_id = register(&events, &username).await;
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.account(
        account_id,
        AccountCommand::VerifyEmail {
            email_digest: "d".into(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();

    let read = || async {
        sqlx::query_as::<_, (String, Option<chrono::DateTime<Utc>>, i64)>(
            "SELECT username, email_verified_at, stream_version FROM grund_accounts WHERE account_id = $1",
        )
        .bind(account_id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = read().await;
    assert_eq!(before.2, 2);

    let mut connection = pool.acquire().await.unwrap();
    let registered = AccountEvent::Registered {
        username: Username::parse("someone-else").unwrap(),
        organisation_id: Uuid::nil(),
        method: RegistrationMethod::Password,
        registered_at: Utc::now(),
    };
    projections::apply_account(account_id, 1, &registered, &mut connection)
        .await
        .unwrap();
    projections::apply_account(
        account_id,
        2,
        &AccountEvent::EmailVerified {
            email_digest: "d".into(),
            verified_at: Utc::now(),
        },
        &mut connection,
    )
    .await
    .unwrap();
    assert_eq!(read().await, before);
}

#[sqlx::test(migrations = false)]
async fn replay_keeps_an_admin_approval_distinct_from_email_verification(
    pool: PgPool,
) -> anyhow::Result<()> {
    use chrono::DateTime;
    use grund_store::delivery::{Model, PageEvent};

    let events = store(&pool).await;
    let id = register(&events, &name("approved")).await;
    let admin = Uuid::from_u128(42);
    let requested = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let approved = requested + chrono::Duration::minutes(1);
    let request = || PageEvent {
        stream_id: format!("grund-account-{id}"),
        version: 2,
        event: AccountEvent::ApprovalRequested {
            requested_at: requested,
        },
    };
    let approval = PageEvent {
        stream_id: format!("grund-account-{id}"),
        version: 3,
        event: AccountEvent::Approved {
            approved_by: Some(admin),
            approved_at: approved,
        },
    };
    let mut conn = pool.acquire().await?;
    for page in [request(), approval, request()] {
        projections::AccountProjection
            .apply(page, &mut conn)
            .await?;
    }
    let row: (DateTime<Utc>, DateTime<Utc>, Uuid, i64, bool) = sqlx::query_as(
        "SELECT approval_requested_at, approved_at, approved_by, stream_version, \
                email_verified_at IS NOT NULL FROM grund_accounts WHERE account_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    assert_eq!(row, (requested, approved, admin, 3, false));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_second_account_with_the_same_username_is_refused_by_its_index(pool: PgPool) {
    let events = store(&pool).await;
    let username = name("taken");
    register(&events, &username).await;

    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    let error = work
        .account(
            Uuid::now_v7(),
            AccountCommand::Register {
                username: username.clone(),
                organisation_id: Uuid::now_v7(),
                method: RegistrationMethod::Password,
                at: Utc::now(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.unique_violation().as_deref(),
        Some("grund_accounts_username_idx")
    );
    drop(work);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM grund_accounts WHERE username = $1")
        .bind(username.as_str())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test(migrations = false)]
async fn a_long_stream_loads_from_its_snapshot_to_the_same_state_as_a_full_replay(pool: PgPool) {
    let events = store(&pool).await;
    let account_id = register(&events, &name("long")).await;
    for i in 0..230 {
        let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
        work.account(
            account_id,
            AccountCommand::VerifyEmail {
                email_digest: format!("d{i}"),
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
        work.commit().await.unwrap();
    }
    let version: i64 = sqlx::query_scalar(
        "SELECT version FROM mire_snapshots WHERE tenant='grund' AND stream_id=$1 AND schema_version=1",
    )
    .bind(format!("grund-account-{account_id}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(version, 200);

    let full = events
        .load::<Account>(&account_id.to_string())
        .await
        .unwrap()
        .unwrap();
    let snapshotted = events
        .load_snapshotted::<Account>(&account_id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(full.version, 231);
    assert_eq!(snapshotted.version, full.version);
    assert_eq!(snapshotted.state, full.state);
}

#[sqlx::test(migrations = false)]
async fn a_throttle_window_counts_hits_and_a_new_window_starts_again(pool: PgPool) {
    store(&pool).await;
    let key = [9u8; 32];
    let window = Duration::from_secs(2);
    let first = throttle::hit(&pool, throttle::Scope::LoginFailure, &key, window)
        .await
        .unwrap();
    let second = throttle::hit(&pool, throttle::Scope::LoginFailure, &key, window)
        .await
        .unwrap();
    assert_eq!(second, first + 1);
    assert_eq!(
        throttle::count(&pool, throttle::Scope::LoginFailure, &key, window)
            .await
            .unwrap(),
        second
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        throttle::count(&pool, throttle::Scope::LoginFailure, &key, window)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        throttle::hit(&pool, throttle::Scope::LoginFailure, &key, window)
            .await
            .unwrap(),
        1
    );
    throttle::clear(&pool, throttle::Scope::LoginFailure, &key)
        .await
        .unwrap();
    assert_eq!(
        throttle::count(&pool, throttle::Scope::LoginFailure, &key, window)
            .await
            .unwrap(),
        0
    );
}

#[sqlx::test(migrations = false)]
async fn a_reset_link_works_once_and_a_newer_one_replaces_it(pool: PgPool) {
    let events = store(&pool).await;
    let username = name("link");
    let account_id = register(&events, &username).await;
    let email = format!("{username}@example.com");
    let (old, new) = ([1u8; 32], [2u8; 32]);
    let mut tx = pool.begin().await.unwrap();
    tokens::issue(
        &mut tx,
        &old,
        Purpose::ResetPassword,
        account_id,
        &email,
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    tokens::issue(
        &mut tx,
        &new,
        Purpose::ResetPassword,
        account_id,
        &email,
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut connection = pool.acquire().await.unwrap();
    assert!(
        tokens::redeem(&mut connection, &old, Purpose::ResetPassword)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tokens::redeem(&mut connection, &new, Purpose::VerifyEmail)
            .await
            .unwrap()
            .is_none()
    );
    let redeemed = tokens::redeem(&mut connection, &new, Purpose::ResetPassword)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(redeemed.account_id, account_id);
    assert!(
        tokens::redeem(&mut connection, &new, Purpose::ResetPassword)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrations = false)]
async fn every_unexpired_verification_link_works_until_one_is_used(pool: PgPool) {
    let events = store(&pool).await;
    let username = name("verify");
    let account_id = register(&events, &username).await;
    let email = format!("{username}@example.com");
    let (first, second) = ([3u8; 32], [4u8; 32]);
    let mut tx = pool.begin().await.unwrap();
    for digest in [&first, &second] {
        tokens::issue(
            &mut tx,
            digest,
            Purpose::VerifyEmail,
            account_id,
            &email,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    assert!(
        tokens::peek(&pool, &first, Purpose::VerifyEmail)
            .await
            .unwrap()
            .is_some()
    );
    let mut connection = pool.acquire().await.unwrap();
    let redeemed = tokens::redeem(&mut connection, &first, Purpose::VerifyEmail)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(redeemed.account_id, account_id);
    assert!(
        tokens::redeem(&mut connection, &second, Purpose::VerifyEmail)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrations = false)]
async fn an_account_cannot_revoke_another_accounts_session(pool: PgPool) {
    store(&pool).await;
    let (owner, intruder) = (Uuid::now_v7(), Uuid::now_v7());
    let session_id = Uuid::now_v7();
    let mut connection = pool.acquire().await.unwrap();
    sessions::insert(
        &mut connection,
        sessions::NewSession {
            session_id,
            token_digest: &[3u8; 32],
            account_id: owner,
            max_age: Duration::from_secs(3600),
            user_agent: "test",
            client_address: "",
            kind: "browser",
        },
    )
    .await
    .unwrap();
    assert!(!sessions::revoke(&pool, intruder, session_id).await.unwrap());
    assert!(
        sessions::find(&pool, &[3u8; 32], Duration::from_secs(3600), "browser")
            .await
            .unwrap()
            .is_some()
    );
    assert!(sessions::revoke(&pool, owner, session_id).await.unwrap());
    assert!(
        sessions::find(&pool, &[3u8; 32], Duration::from_secs(3600), "browser")
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrations = false)]
async fn replaying_an_organisation_stream_never_brings_a_removed_member_back(pool: PgPool) {
    use grund_domain::organisation::{Departure, OrganisationEvent, OrganisationKind, Role};
    grund_store::migrate(&pool).await.unwrap();
    let organisation_id = Uuid::now_v7();
    let (owner, member) = (Uuid::now_v7(), Uuid::now_v7());
    let at = Utc::now();
    let events = [
        OrganisationEvent::Created {
            slug: name("replay"),
            kind: OrganisationKind::Shared,
            created_by: owner,
            created_at: at,
        },
        OrganisationEvent::MemberAdded {
            account_id: owner,
            role: Role::Owner,
            added_at: at,
        },
        OrganisationEvent::MemberAdded {
            account_id: member,
            role: Role::Member,
            added_at: at,
        },
        OrganisationEvent::MemberRemoved {
            account_id: member,
            departure: Departure::Removed,
            removed_by: owner,
            removed_at: at,
        },
    ];
    let mut connection = pool.acquire().await.unwrap();
    for _ in 0..2 {
        for (offset, event) in events.iter().enumerate() {
            projections::apply_organisation(
                organisation_id,
                offset as i64 + 1,
                event,
                &mut connection,
            )
            .await
            .unwrap();
        }
    }
    let members: Vec<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM grund_memberships WHERE organisation_id = $1")
            .bind(organisation_id)
            .fetch_all(&mut *connection)
            .await
            .unwrap();
    assert_eq!(members, vec![owner]);
    let kind: String =
        sqlx::query_scalar("SELECT kind FROM grund_organisations WHERE organisation_id = $1")
            .bind(organisation_id)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(kind, "shared");
}

#[sqlx::test(migrations = false)]
async fn a_single_instance_adopts_its_one_organisation_and_refuses_to_choose_between_two(
    pool: PgPool,
) {
    use grund_store::organisations::{InstanceCheck, prepare_single_instance};
    let events = store(&pool).await;
    assert_eq!(
        prepare_single_instance(&pool).await.unwrap(),
        InstanceCheck::Ready,
        "an empty database waits for its first sign-up"
    );
    let first = register(&events, &name("one")).await;
    let organisation_id: Uuid =
        sqlx::query_scalar("SELECT organisation_id FROM grund_accounts WHERE account_id = $1")
            .bind(first)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        prepare_single_instance(&pool).await.unwrap(),
        InstanceCheck::Adopted(organisation_id)
    );
    assert_eq!(
        prepare_single_instance(&pool).await.unwrap(),
        InstanceCheck::Ready
    );

    sqlx::query("DELETE FROM grund_instance")
        .execute(&pool)
        .await
        .unwrap();
    register(&events, &name("two")).await;
    assert_eq!(
        prepare_single_instance(&pool).await.unwrap(),
        InstanceCheck::TooMany(2)
    );
}

fn machine_name(text: &str) -> grund_config::names::MachineName {
    grund_config::names::MachineName::parse(text).unwrap()
}

fn machine_key(byte: u8) -> grund_domain::machine::MachineKey {
    grund_domain::machine::MachineKey::from_bytes(&[byte; 32]).unwrap()
}

async fn machine(events: &Log, pool: grund_domain::machine::Pool, name: &str, key: u8) -> Uuid {
    let machine_id = Uuid::now_v7();
    let mut work = Work::begin(events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        grund_domain::machine::MachineCommand::Register {
            pool,
            name: machine_name(name),
            key: machine_key(key),
            token_id: Uuid::now_v7(),
            minted_by: "account:test".into(),
            facts: grund_domain::machine::MachineFacts::default(),
            provider_machine_id: None,
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();
    machine_id
}

#[sqlx::test(migrations = false)]
async fn a_lease_moves_a_machine_into_the_lessee_pool_and_back_out(pool: PgPool) {
    use grund_domain::machine::{MachineCommand, Pool};
    use grund_store::machines;
    let events = store(&pool).await;
    let username = name("lessee");
    register(&events, &username).await;
    let organisation_id: Uuid =
        sqlx::query_scalar("SELECT organisation_id FROM grund_organisations WHERE slug = $1")
            .bind(username.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    let machine_id = machine(&events, Pool::Management, "gm-1", 1).await;
    assert_eq!(
        machines::machine(&pool, machine_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "available"
    );
    assert!(
        machines::organisation_machines(&pool, organisation_id)
            .await
            .unwrap()
            .is_empty()
    );

    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        MachineCommand::Lease {
            actor: Uuid::now_v7(),
            lease_id: Uuid::now_v7(),
            organisation_id,
            name: machine_name("web-1"),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();
    let listed = machines::organisation_machines(&pool, organisation_id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].pool_name.as_deref(), Some("web-1"));
    assert_eq!(listed[0].lessee_slug.as_deref(), Some(username.as_str()));

    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        MachineCommand::Rekey {
            key: machine_key(2),
            token_id: Uuid::now_v7(),
            facts: grund_domain::machine::MachineFacts::default(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();
    let serviced = machines::organisation_machines(&pool, organisation_id)
        .await
        .unwrap();
    assert_eq!(serviced.len(), 1, "a serviced machine stays leased");
    assert_eq!(serviced[0].pool_name.as_deref(), Some("web-1"));
    let key: String =
        sqlx::query_scalar("SELECT public_key FROM grund_machines WHERE machine_id=$1")
            .bind(machine_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(key, machine_key(2).as_hex());

    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        MachineCommand::EndLease {
            actor: Uuid::now_v7(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();
    assert!(
        machines::organisation_machines(&pool, organisation_id)
            .await
            .unwrap()
            .is_empty()
    );
    let row = machines::machine(&pool, machine_id).await.unwrap().unwrap();
    assert_eq!(row.state, "returning");
    assert_eq!(row.lease_id, None);
    let returning_owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT returning_organisation_id FROM grund_machines WHERE machine_id=$1",
    )
    .bind(machine_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(returning_owner, Some(organisation_id));
    let persisted_owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT (data->>'organisation_id')::uuid FROM mire_events \
         WHERE stream_id=$1 AND data->>'type'='lease_ended' \
         ORDER BY version DESC LIMIT 1",
    )
    .bind(format!("grund-machine-{machine_id}"))
    .fetch_optional(&pool)
    .await
    .unwrap()
    .flatten();
    assert_eq!(persisted_owner, Some(organisation_id));
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        MachineCommand::Reregister {
            key: machine_key(3),
            token_id: Uuid::now_v7(),
            facts: grund_domain::machine::MachineFacts::default(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();
    let cleared: Option<Uuid> = sqlx::query_scalar(
        "SELECT returning_organisation_id FROM grund_machines WHERE machine_id=$1",
    )
    .bind(machine_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cleared, None);
}

#[sqlx::test(migrations = false)]
async fn an_ended_lease_loses_the_managed_directories_on_its_wiped_machine(pool: PgPool) {
    use grund_config::app::spec::{AppName, AppSettings};
    use grund_domain::{
        app::AppCommand,
        machine::{MachineCommand, Pool},
        volume::VolumeCommand,
    };
    let events = store(&pool).await;
    let username = name("lessee");
    register(&events, &username).await;
    let organisation_id: Uuid =
        sqlx::query_scalar("SELECT organisation_id FROM grund_organisations WHERE slug = $1")
            .bind(username.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    let machine_id = machine(&events, Pool::Management, "gm-1", 1).await;
    let app_id = Uuid::now_v7();
    let stack_id = Uuid::now_v7();
    let directory = Uuid::now_v7();
    let bound = Uuid::now_v7();
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        MachineCommand::Lease {
            actor: Uuid::now_v7(),
            lease_id: Uuid::now_v7(),
            organisation_id,
            name: machine_name("web-1"),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.app(
        app_id,
        AppCommand::Create {
            actor: Uuid::nil(),
            organisation_id,
            name: AppName::parse("db").unwrap(),
            settings: AppSettings::default(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.app(
        app_id,
        AppCommand::AssignStack {
            stack_id,
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    for (volume_id, volume, source) in [
        (directory, "data", None),
        (bound, "srv", Some("/srv/data".to_string())),
    ] {
        for command in [
            VolumeCommand::Request {
                organisation_id,
                app_id,
                name: volume.into(),
                path: format!("/{volume}"),
                source,
                backup: false,
                size_gib: None,
                at: Utc::now(),
            },
            VolumeCommand::Place {
                machine_id,
                at: Utc::now(),
            },
            VolumeCommand::Attach {
                machine_id,
                path: format!("/{volume}"),
                at: Utc::now(),
            },
        ] {
            work.volume(volume_id, command).await.unwrap();
        }
    }
    work.commit().await.unwrap();

    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.machine(
        machine_id,
        MachineCommand::EndLease {
            actor: Uuid::now_v7(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();

    let status = |volume_id: Uuid| {
        sqlx::query_as::<_, (String, Option<Uuid>, Option<String>)>(
            "SELECT status, lost_host_id, lost_host_name FROM grund_volumes WHERE volume_id = $1",
        )
        .bind(volume_id)
        .fetch_one(&pool)
    };
    assert_eq!(
        status(directory).await.unwrap(),
        ("lost".into(), Some(machine_id), Some("gm-1".into()))
    );
    assert_eq!(
        status(bound).await.unwrap(),
        ("attached".into(), None, None)
    );
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    let app = work.load_app(app_id).await.unwrap();
    assert_eq!(app.lost_volumes.len(), 1);
    assert_eq!(app.lost_volumes[0].volume_id, directory);
    assert_eq!(app.stack_owner, Some(stack_id));
}

#[sqlx::test(migrations = false)]
async fn replaying_a_machine_event_leaves_its_row_unchanged(pool: PgPool) {
    use grund_domain::machine::{MachineEvent, Pool};
    use grund_store::machines;
    let events = store(&pool).await;
    let machine_id = machine(&events, Pool::Management, "gm-2", 2).await;
    let mut connection = pool.acquire().await.unwrap();
    projections::apply_machine(
        machine_id,
        1,
        &MachineEvent::Revoked {
            revoked_by: Uuid::now_v7(),
            revoked_at: Utc::now(),
        },
        &mut connection,
    )
    .await
    .unwrap();
    assert_eq!(
        machines::machine(&pool, machine_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "available"
    );
}

#[sqlx::test(migrations = false)]
async fn two_live_machines_cannot_share_a_name_in_one_pool_or_a_key_anywhere(pool: PgPool) {
    use grund_domain::machine::{MachineCommand, Pool};
    let events = store(&pool).await;
    machine(&events, Pool::Management, "gm-3", 3).await;
    let register = |name: &str, key: u8| MachineCommand::Register {
        pool: Pool::Management,
        name: machine_name(name),
        key: machine_key(key),
        token_id: Uuid::now_v7(),
        minted_by: "account:test".into(),
        facts: grund_domain::machine::MachineFacts::default(),
        provider_machine_id: None,
        at: Utc::now(),
    };
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    let error = work
        .machine(Uuid::now_v7(), register("gm-3", 4))
        .await
        .unwrap_err();
    assert_eq!(
        error.unique_violation().as_deref(),
        Some("grund_machines_management_name_idx")
    );
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    let error = work
        .machine(Uuid::now_v7(), register("gm-4", 3))
        .await
        .unwrap_err();
    assert_eq!(
        error.unique_violation().as_deref(),
        Some("grund_machines_key_idx")
    );
}

#[sqlx::test(migrations = false)]
async fn migration_42_applies_after_the_existing_43_or_newer_ledger(pool: PgPool) {
    let baseline = sqlx::migrate::Migrator::with_migrations(
        grund_store::MIGRATOR
            .iter()
            .filter(|migration| migration.version != 42)
            .cloned()
            .collect(),
    );
    baseline.run(&pool).await.unwrap();
    let events = Log::new(pool.clone());
    events.prepare().await.unwrap();
    let username = name("pre42");
    let account_id = register(&events, &username).await;
    let before: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version,checksum FROM _sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(before.iter().any(|(version, _)| *version == 43));
    assert!(!before.iter().any(|(version, _)| *version == 42));
    for migration in grund_store::MIGRATOR
        .iter()
        .filter(|migration| migration.version > 42)
    {
        assert!(
            before
                .iter()
                .any(|(version, _)| *version == migration.version)
        );
    }

    grund_store::migrate(&pool).await.unwrap();
    let mut after: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version,checksum FROM _sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(after.iter().any(|(version, _)| *version == 42));
    after.retain(|(version, _)| *version != 42);
    assert_eq!(after, before);
    let viewer = accounts::viewer(&mut pool.acquire().await.unwrap(), account_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(viewer.username, username.as_str());
    assert_eq!(viewer.memberships[0].role, "owner");

    sqlx::query(
        "INSERT INTO grund_agent_update_completed_attempts(attempt_id,attempt,stream_version) \
         VALUES($1,$2,1)",
    )
    .bind(Uuid::now_v7())
    .bind(serde_json::json!({"phase":"cancelled"}))
    .execute(&pool)
    .await
    .unwrap();
    let error = sqlx::query(
        "INSERT INTO grund_agent_update_completed_attempts(attempt_id,attempt,stream_version) \
         VALUES($1,$2,2)",
    )
    .bind(Uuid::now_v7())
    .bind(serde_json::json!({"phase":"quiescing"}))
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );
}

#[sqlx::test(migrations = false)]
async fn migration_45_extends_the_existing_44_credential_ledger_without_rewriting_it(pool: PgPool) {
    let baseline = sqlx::migrate::Migrator::with_migrations(
        grund_store::MIGRATOR
            .iter()
            .filter(|migration| migration.version <= 44)
            .cloned()
            .collect(),
    );
    baseline.run(&pool).await.unwrap();
    let events = Log::new(pool.clone());
    events.prepare().await.unwrap();
    // Seed the address as schema 44 did, before the signup request table existed.
    let username = name("pre45");
    let (mut registration, actor) = registration(&events, &username).await;
    sqlx::query(
        "INSERT INTO grund_account_emails (account_id,email,email_normalized) VALUES ($1,$2,$2)",
    )
    .bind(actor)
    .bind(format!("{username}@example.com"))
    .execute(&mut **registration.sql())
    .await
    .unwrap();
    registration.commit().await.unwrap();
    let org: Uuid =
        sqlx::query_scalar("SELECT organisation_id FROM grund_memberships WHERE account_id=$1")
            .bind(actor)
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut apps = Vec::new();
    for template in ["postgres", "redis", "seaweedfs"] {
        let app = Uuid::now_v7();
        let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
        work.app(
            app,
            grund_domain::app::AppCommand::Create {
                actor,
                organisation_id: org,
                name: grund_config::app::spec::AppName::parse(template).unwrap(),
                settings: grund_config::app::spec::AppSettings::default(),
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
        grund_store::apps::insert_secret(
            work.sql(),
            app,
            org,
            "credential",
            |_| Uuid::now_v7().as_bytes().to_vec(),
            actor,
        )
        .await
        .unwrap();
        work.commit().await.unwrap();
        apps.push(app);
        let inserted = sqlx::query("INSERT INTO grund_template_credentials(organisation_id,app_id,name,version,template) VALUES($1,$2,'credential',1,$3)")
            .bind(org).bind(app).bind(template).execute(&pool).await;
        if template == "seaweedfs" {
            let error = inserted.unwrap_err();
            assert_eq!(
                error
                    .as_database_error()
                    .and_then(|error| error.code())
                    .as_deref(),
                Some("23514")
            );
        } else {
            inserted.unwrap();
        }
    }
    sqlx::query("INSERT INTO grund_template_credential_reveals(organisation_id,reveal_id,app_id,actor,name,version) VALUES($1,$2,$3,$4,'credential',1)")
        .bind(org).bind(Uuid::now_v7()).bind(apps[0]).bind(actor).execute(&pool).await.unwrap();
    let before_ledger: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version,checksum FROM _sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(before_ledger.last().map(|(version, _)| *version), Some(44));
    let before_credentials: Vec<(Uuid, String, i32, String, Vec<u8>)> = sqlx::query_as(
        "SELECT c.app_id,c.name,c.version,c.template,s.sealed FROM grund_template_credentials c JOIN grund_app_secrets s USING(app_id,name,version) WHERE c.organisation_id=$1 ORDER BY c.app_id,c.name,c.version",
    ).bind(org).fetch_all(&pool).await.unwrap();
    let before_audit: Vec<(Uuid, Uuid, Uuid, String, i32, chrono::DateTime<Utc>)> = sqlx::query_as(
        "SELECT reveal_id,app_id,actor,name,version,revealed_at FROM grund_template_credential_reveals WHERE organisation_id=$1 ORDER BY reveal_id",
    ).bind(org).fetch_all(&pool).await.unwrap();

    grund_store::migrate(&pool).await.unwrap();

    let after_ledger: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version,checksum FROM _sqlx_migrations WHERE success AND version<=44 ORDER BY version",
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(after_ledger, before_ledger);
    let applied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version=45 AND success)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(applied);
    let after_credentials: Vec<(Uuid, String, i32, String, Vec<u8>)> = sqlx::query_as(
        "SELECT c.app_id,c.name,c.version,c.template,s.sealed FROM grund_template_credentials c JOIN grund_app_secrets s USING(app_id,name,version) WHERE c.organisation_id=$1 ORDER BY c.app_id,c.name,c.version",
    ).bind(org).fetch_all(&pool).await.unwrap();
    assert!(after_credentials == before_credentials);
    let after_audit: Vec<(Uuid, Uuid, Uuid, String, i32, chrono::DateTime<Utc>)> = sqlx::query_as(
        "SELECT reveal_id,app_id,actor,name,version,revealed_at FROM grund_template_credential_reveals WHERE organisation_id=$1 ORDER BY reveal_id",
    ).bind(org).fetch_all(&pool).await.unwrap();
    assert_eq!(after_audit, before_audit);
    sqlx::query("INSERT INTO grund_template_credentials(organisation_id,app_id,name,version,template) VALUES($1,$2,'credential',1,'seaweedfs')")
        .bind(org).bind(apps[2]).execute(&pool).await.unwrap();
    let invalid = sqlx::query("INSERT INTO grund_template_credentials(organisation_id,app_id,name,version,template) VALUES($1,$2,'credential',1,'minio')")
        .bind(org).bind(apps[2]).execute(&pool).await.unwrap_err();
    assert_eq!(
        invalid
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );
}
