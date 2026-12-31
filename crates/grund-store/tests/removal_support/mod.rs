#![allow(dead_code)]

use chrono::Utc;
use grund_config::names::Username;
use grund_domain::{
    account::{AccountCommand, AccountEvent, RegistrationMethod},
    organisation::{OrganisationCommand, OrganisationEvent, OrganisationKind},
    removal::Removal,
};
use grund_store::{
    account_removal::{self, Candidate},
    accounts, projections,
    work::Work,
};
use mire::EventStore;
use sqlx::PgPool;
use uuid::Uuid;

pub async fn store(pool: &PgPool) -> EventStore {
    grund_store::migrate(pool).await.unwrap();
    EventStore::new(pool.clone())
}

pub async fn sign_up(events: &EventStore, username: &str) -> (Uuid, Uuid) {
    let (account_id, organisation_id) = (Uuid::now_v7(), Uuid::now_v7());
    let username = Username::parse(username).unwrap();
    let mut work = Work::begin(events, Uuid::now_v7(), "test").await.unwrap();
    let method = RegistrationMethod::Password;
    let register = AccountCommand::Register {
        username: username.clone(),
        organisation_id,
        method,
        at: Utc::now(),
    };
    work.account(account_id, register).await.unwrap();
    let kind = OrganisationKind::Personal;
    let create = OrganisationCommand::Create {
        kind,
        slug: username.clone(),
        owner: account_id,
        at: Utc::now(),
    };
    work.organisation(organisation_id, create).await.unwrap();
    let email = format!("{username}@example.com");
    accounts::insert_email(work.sql(), account_id, &email, &email)
        .await
        .unwrap();
    work.commit().await.unwrap();
    (account_id, organisation_id)
}

pub async fn age(pool: &PgPool) {
    sqlx::query(
        "UPDATE grund_accounts SET registered_at = now() - make_interval(hours => \
           CASE username WHEN 'freshsignup' THEN 71 ELSE 80 END), \
         email_verified_at = CASE username WHEN 'confirmedsignup' THEN now() END",
    )
    .execute(pool)
    .await
    .unwrap();
}

pub async fn remove(events: &EventStore, candidate: &Candidate, reason: Removal) {
    let (owner, organisation, at) = (candidate.account_id, candidate.organisation_id, Utc::now());
    let mut work = Work::begin(events, Uuid::now_v7(), "test").await.unwrap();
    let ended = work
        .account(owner, AccountCommand::Remove { reason, at })
        .await;
    assert_eq!(ended.unwrap().len(), 1);
    let command = OrganisationCommand::Remove { owner, at };
    assert_eq!(
        work.organisation(organisation, command)
            .await
            .unwrap()
            .len(),
        1
    );
    account_removal::erase_plain_rows(work.sql(), owner)
        .await
        .unwrap();
    work.commit().await.unwrap();
}

pub async fn named(pool: &PgPool, name: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM grund_accounts WHERE username = $1) \
              + (SELECT count(*) FROM grund_organisations WHERE slug = $1)",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap()
}

pub async fn count(pool: &PgPool, table: &str) -> i64 {
    let query = format!("SELECT count(*) FROM {table}");
    sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .fetch_one(pool)
        .await
        .unwrap()
}

pub async fn rebuild(pool: &PgPool) {
    for table in ["grund_memberships", "grund_organisations", "grund_accounts"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
            .execute(pool)
            .await
            .unwrap();
    }
    let recorded: Vec<(String, i64, serde_json::Value)> = sqlx::query_as(
        "SELECT stream_id, stream_version, data FROM es_events \
         WHERE stream_id LIKE 'grund-account-%' OR stream_id LIKE 'grund-organisation-%' \
         ORDER BY global_position",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    for (stream, version, data) in recorded {
        if let Ok(id) = projections::stream_uuid(&stream, "grund-account") {
            let event: AccountEvent = serde_json::from_value(data).unwrap();
            projections::apply_account(id, version, &event, &mut connection)
                .await
                .unwrap();
        } else {
            let id = projections::stream_uuid(&stream, "grund-organisation").unwrap();
            let event: OrganisationEvent = serde_json::from_value(data).unwrap();
            projections::apply_organisation(id, version, &event, &mut connection)
                .await
                .unwrap();
        }
    }
}
