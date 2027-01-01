use chrono::Utc;
use grund_config::names::Username;
use grund_domain::organisation::{OrganisationCommand, OrganisationKind};
use grund_store::eventing::Log;
use grund_store::{
    organisation_secrets::{self as secrets, Envelope},
    work::Work,
};
use sqlx::PgPool;
use uuid::Uuid;

pub async fn organisation(pool: &PgPool) -> Uuid {
    grund_store::migrate(pool).await.unwrap();
    let events = Log::new(pool.clone());
    let organisation_id = Uuid::now_v7();
    let slug = format!("secrets-{}", &Uuid::now_v7().simple().to_string()[20..]);
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await.unwrap();
    work.organisation(
        organisation_id,
        OrganisationCommand::Create {
            kind: OrganisationKind::Shared,
            slug: Username::parse(&slug).unwrap(),
            owner: Uuid::now_v7(),
            at: Utc::now(),
        },
    )
    .await
    .unwrap();
    work.commit().await.unwrap();
    organisation_id
}

pub fn envelope(value: &[u8]) -> Envelope {
    Envelope {
        kek_id: "k-old".into(),
        wrapped_dek: vec![1; 60],
        ciphertext: value.to_vec(),
    }
}

pub async fn set(pool: &PgPool, org: Uuid, name: &str, value: &[u8]) -> (Uuid, i32) {
    let mut tx = pool.begin().await.unwrap();
    let (id, version, _) = secrets::insert(&mut tx, org, name, |_, _| envelope(value), Uuid::nil())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (id, version)
}
