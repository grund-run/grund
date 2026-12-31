mod removal_support;

use chrono::Utc;
use grund_config::names::Username;
use grund_domain::{
    account::{AccountEvent, RegistrationMethod},
    organisation::{OrganisationEvent, OrganisationKind},
    removal::Removal,
};
use grund_store::{account_removal, projections};
use removal_support::{age, count, named, rebuild, remove, sign_up, store};
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrations = false)]
async fn only_unconfirmed_sign_ups_past_their_time_are_candidates(pool: PgPool) {
    let events = store(&pool).await;
    let (old, _) = sign_up(&events, "oldsignup").await;
    sign_up(&events, "freshsignup").await;
    sign_up(&events, "confirmedsignup").await;
    age(&pool).await;

    let found = account_removal::unconfirmed(&pool, 72, None, 100)
        .await
        .unwrap();
    let ids: Vec<Uuid> = found.iter().map(|c| c.account_id).collect();
    assert_eq!(ids, vec![old]);
}

#[sqlx::test(migrations = false)]
async fn a_removed_sign_up_frees_its_name_even_after_a_replay(pool: PgPool) {
    let events = store(&pool).await;
    let (account_id, organisation_id) = sign_up(&events, "qwertyuiop").await;
    age(&pool).await;
    let candidate = account_removal::unconfirmed(&pool, 72, None, 100)
        .await
        .unwrap()
        .remove(0);
    remove(&events, &candidate, Removal::Unconfirmed).await;

    assert_eq!(named(&pool, "qwertyuiop").await, 0);
    assert_eq!(count(&pool, "grund_account_emails").await, 0);
    assert!(
        account_removal::unconfirmed(&pool, 72, None, 100)
            .await
            .unwrap()
            .is_empty()
    );

    let mut connection = pool.acquire().await.unwrap();
    let username = Username::parse("qwertyuiop").unwrap();
    let method = RegistrationMethod::Password;
    let registered = AccountEvent::Registered {
        username: username.clone(),
        organisation_id,
        method,
        registered_at: Utc::now(),
    };
    projections::apply_account(account_id, 1, &registered, &mut connection)
        .await
        .unwrap();
    let kind = OrganisationKind::Personal;
    let created = OrganisationEvent::Created {
        slug: username,
        kind,
        created_by: account_id,
        created_at: Utc::now(),
    };
    projections::apply_organisation(organisation_id, 1, &created, &mut connection)
        .await
        .unwrap();
    assert_eq!(
        named(&pool, "qwertyuiop").await,
        0,
        "a replay took the name back"
    );

    sign_up(&events, "qwertyuiop").await;
}

#[sqlx::test(migrations = false)]
async fn a_removal_survives_a_projection_rebuild(pool: PgPool) {
    let events = store(&pool).await;
    sign_up(&events, "botsignup").await;
    let (kept, kept_organisation) = sign_up(&events, "confirmedsignup").await;
    age(&pool).await;
    let candidate = account_removal::unconfirmed(&pool, 72, None, 100)
        .await
        .unwrap()
        .remove(0);
    remove(&events, &candidate, Removal::Unconfirmed).await;

    rebuild(&pool).await;

    assert_eq!(
        named(&pool, "botsignup").await,
        0,
        "the rebuild brought the bot back"
    );
    let removed: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM grund_organisations WHERE organisation_id = $1")
            .bind(candidate.organisation_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(removed.is_some());
    let memberships: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT organisation_id, account_id FROM grund_memberships")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(memberships, vec![(kept_organisation, kept)]);
    assert_eq!(named(&pool, "confirmedsignup").await, 2);
    sign_up(&events, "botsignup").await;
}
