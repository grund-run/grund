mod removal_support;

use grund_domain::removal::Removal;
use grund_store::account_removal::{self, Verdict};
use removal_support::{age, named, rebuild, remove, sign_up, store};
use sqlx::PgPool;
use uuid::Uuid;

async fn member(pool: &PgPool, organisation_id: Uuid, account_id: Uuid) {
    sqlx::query("INSERT INTO grund_memberships VALUES ($1, $2, 'member', 1)")
        .bind(organisation_id)
        .bind(account_id)
        .execute(pool)
        .await
        .unwrap();
}

async fn app(pool: &PgPool, organisation_id: Uuid, account_id: Uuid) {
    sqlx::query(
        "INSERT INTO grund_apps (app_id, organisation_id, name, settings, created_by, created_at, stream_version) \
         VALUES ($1, $2, 'web', '{}', $3, now(), 1)",
    )
    .bind(Uuid::now_v7())
    .bind(organisation_id)
    .bind(account_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn verdict(pool: &PgPool, username: &str) -> Verdict {
    account_removal::named(pool, username).await.unwrap()
}

#[sqlx::test(migrations = false)]
async fn a_named_account_goes_only_when_nothing_else_needs_it(pool: PgPool) {
    let events = store(&pool).await;
    let (test, _) = sign_up(&events, "confirmedsignup").await;
    let (guest, _) = sign_up(&events, "guestaccount").await;
    let (_, host_organisation) = sign_up(&events, "hostaccount").await;
    let (builder, workshop) = sign_up(&events, "builderaccount").await;
    member(&pool, host_organisation, guest).await;
    app(&pool, workshop, builder).await;
    age(&pool).await;

    let Verdict::Remove(candidate) = verdict(&pool, "confirmedsignup").await else {
        panic!("a confirmed test account stays")
    };
    assert_eq!(candidate.account_id, test);
    assert_eq!(
        verdict(&pool, "guestaccount").await,
        Verdict::Keep("it belongs to another organisation")
    );
    assert_eq!(
        verdict(&pool, "hostaccount").await,
        Verdict::Keep("its organisation has other members")
    );
    let resources = "its organisation has apps, machines or other resources";
    assert_eq!(
        verdict(&pool, "builderaccount").await,
        Verdict::Keep(resources)
    );
    assert_eq!(
        verdict(&pool, "nosuchaccount").await,
        Verdict::Keep("no such account")
    );
    let unconfirmed = account_removal::unconfirmed(&pool, 72, None, 100)
        .await
        .unwrap();
    assert!(
        unconfirmed.is_empty(),
        "the kept unconfirmed ones are not candidates either: {unconfirmed:?}"
    );
}

#[sqlx::test(migrations = false)]
async fn removing_named_accounts_leaves_the_others_alone(pool: PgPool) {
    let events = store(&pool).await;
    sign_up(&events, "confirmedsignup").await;
    let (keep, keep_organisation) = sign_up(&events, "keepaccount").await;
    let (_, shared) = sign_up(&events, "teamaccount").await;
    member(&pool, shared, keep).await;
    age(&pool).await;

    let Verdict::Remove(candidate) = verdict(&pool, "confirmedsignup").await else {
        panic!()
    };
    remove(&events, &candidate, Removal::Operator).await;
    assert_eq!(
        verdict(&pool, "confirmedsignup").await,
        Verdict::Keep("no such account")
    );
    rebuild(&pool).await;
    member(&pool, shared, keep).await;

    assert_eq!(named(&pool, "confirmedsignup").await, 0);
    assert_eq!(
        named(&pool, "keepaccount").await + named(&pool, "teamaccount").await,
        4
    );
    let kept: Vec<(Uuid, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT organisation_id, deleted_at FROM grund_organisations WHERE organisation_id = ANY($1) ORDER BY 1",
    )
    .bind(vec![keep_organisation, shared])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(kept.iter().all(|(_, deleted)| deleted.is_none()) && kept.len() == 2);
}
