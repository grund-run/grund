mod removal_support;

use grund_store::{account_removal, unconfirmed_cleanup};
use removal_support::{sign_up, store};
use sqlx::PgPool;

#[sqlx::test(migrations = false)]
async fn the_cleanup_leaves_sign_ups_from_before_it_became_active(pool: PgPool) {
    let events = store(&pool).await;
    let (backlog, _) = sign_up(&events, "backlogsignup").await;
    let (since, first) = unconfirmed_cleanup::activate(&pool).await.unwrap();
    assert!(first);
    let (later, _) = sign_up(&events, "latersignup").await;
    for table in ["grund_accounts", "grund_unconfirmed_cleanup"] {
        let column = if table == "grund_accounts" {
            "registered_at"
        } else {
            "active_since"
        };
        let statement = format!("UPDATE {table} SET {column} = {column} - interval '80 hours'");
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&pool)
            .await
            .unwrap();
    }

    let (moved, again) = unconfirmed_cleanup::activate(&pool).await.unwrap();
    assert!(!again, "activation is recorded once");
    assert_eq!(moved, since - chrono::Duration::hours(80));
    let ids = |found: Vec<account_removal::Candidate>| {
        found.iter().map(|c| c.account_id).collect::<Vec<_>>()
    };
    let automatic = account_removal::unconfirmed(&pool, 72, Some(moved), 100)
        .await
        .unwrap();
    assert_eq!(
        ids(automatic),
        vec![later],
        "the backlog waits for the operator"
    );
    let operator = account_removal::unconfirmed(&pool, 72, None, 100)
        .await
        .unwrap();
    assert_eq!(ids(operator), vec![backlog, later]);
}
