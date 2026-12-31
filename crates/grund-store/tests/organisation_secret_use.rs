mod secret_fixtures;

use grund_store::{
    organisation_secret_audit::{self as audit, Act},
    organisation_secret_changes as changes,
};
use secret_fixtures::{organisation, set};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

async fn stack(pool: &PgPool, org: Uuid, status: &str, pins: serde_json::Value) {
    let state = json!({
        "desired_revision": 2,
        "applied_revision": 1,
        "revisions": {
            "1": {"services": {"web": {"release": {"secret_versions": [
                {"name": "shared", "version": 1, "source": "organisation"}]}}}},
            "2": {"services": {"web": {"release": {"secret_versions": pins}}}},
        }
    });
    let name = format!("s{}", &Uuid::now_v7().simple().to_string()[24..]);
    sqlx::query(
        "INSERT INTO grund_stacks (organisation_id, stack_id, name, state, status, stream_version) \
         VALUES ($1, $2, $3, $4, $5, 1)",
    )
    .bind(org)
    .bind(Uuid::now_v7())
    .bind(name)
    .bind(state)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = false)]
async fn only_organisation_pins_of_live_stack_revisions_count(pool: PgPool) {
    let org = organisation(&pool).await;
    stack(
        &pool,
        org,
        "ready",
        json!([{"name": "app-only", "version": 1}]),
    )
    .await;
    stack(
        &pool,
        org,
        "deleted",
        json!([{"name": "gone", "version": 1, "source": "organisation"}]),
    )
    .await;
    stack(
        &pool,
        org,
        "ready",
        json!([{"name": "shared", "version": 3, "source": "organisation"}]),
    )
    .await;
    let pinned = |name: &'static str| changes::pinned_versions(&pool, org, name);
    assert_eq!(pinned("shared").await.unwrap(), [1, 3]);
    assert!(pinned("app-only").await.unwrap().is_empty());
    assert!(pinned("gone").await.unwrap().is_empty());
    let other = organisation(&pool).await;
    assert!(
        changes::pinned_versions(&pool, other, "shared")
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrations = false)]
async fn the_audit_trail_names_acts_and_never_holds_a_value(pool: PgPool) {
    let org = organisation(&pool).await;
    let (id, version) = set(&pool, org, "api-key", b"hunter2").await;
    let actor = Uuid::now_v7();
    for action in ["set", "reference"] {
        let act = Act {
            organisation_id: org,
            actor,
            action,
            secret_id: id,
            name: "api-key",
            version: Some(version),
            detail: "",
        };
        audit::record(&pool, act).await.unwrap();
    }
    let entries = audit::entries(&pool, org).await.unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|e| e.action.as_str())
            .collect::<Vec<_>>(),
        ["set", "reference"]
    );
    assert!(
        entries
            .iter()
            .all(|e| e.actor == actor && e.version == Some(1))
    );
    let bad = Act {
        organisation_id: org,
        actor,
        action: "read",
        secret_id: id,
        name: "api-key",
        version: None,
        detail: "",
    };
    assert!(audit::record(&pool, bad).await.is_err());
}
