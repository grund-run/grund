mod secret_fixtures;

use grund_store::{organisation_secret_changes as changes, organisation_secrets as secrets};
use secret_fixtures::{envelope, organisation, set};
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrations = false)]
async fn each_set_is_a_new_version_of_one_secret_and_lists_show_the_newest(pool: PgPool) {
    let org = organisation(&pool).await;
    let other = organisation(&pool).await;
    let (id, first) = set(&pool, org, "db-password", b"one").await;
    assert_eq!(
        set(&pool, org, "db-password", b"two").await,
        (id, first + 1)
    );
    set(&pool, org, "api-key", b"key").await;
    let (theirs, _) = set(&pool, other, "db-password", b"theirs").await;
    assert_ne!(theirs, id);
    let listed: Vec<_> = secrets::list(&pool, org)
        .await
        .unwrap()
        .into_iter()
        .map(|m| (m.name, m.version))
        .collect();
    assert_eq!(listed, [("api-key".into(), 1), ("db-password".into(), 2)]);
    let versions = secrets::versions(&pool, org, "db-password").await.unwrap();
    assert_eq!(
        versions.iter().map(|m| m.version).collect::<Vec<_>>(),
        [2, 1]
    );
    let newest = secrets::stored(&pool, org, "db-password", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((newest.secret_id, newest.version), (id, 2));
    assert_eq!(newest.envelope.ciphertext, b"two");
    let old = secrets::stored(&pool, org, "db-password", Some(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.envelope.ciphertext, b"one");
    assert!(
        secrets::stored(&pool, org, "db-password", Some(3))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        secrets::stored(&pool, org, "missing", None)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrations = false)]
async fn a_name_outside_the_secret_alphabet_is_refused(pool: PgPool) {
    let org = organisation(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    let refused = secrets::insert(
        &mut tx,
        org,
        "Not_Valid",
        |_, _| envelope(b"x"),
        Uuid::nil(),
    );
    assert!(refused.await.is_err());
}

#[sqlx::test(migrations = false)]
async fn a_rename_keeps_the_id_and_versions_and_refuses_a_taken_name(pool: PgPool) {
    let org = organisation(&pool).await;
    let (id, _) = set(&pool, org, "old-name", b"v").await;
    set(&pool, org, "taken", b"t").await;
    assert!(!changes::rename(&pool, id, "taken").await.unwrap());
    assert!(changes::rename(&pool, id, "new-name").await.unwrap());
    assert_eq!(
        changes::secret_id(&pool, org, "new-name").await.unwrap(),
        Some(id)
    );
    assert_eq!(
        changes::secret_id(&pool, org, "old-name").await.unwrap(),
        None
    );
    let stored = secrets::stored(&pool, org, "new-name", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((stored.secret_id, stored.version), (id, 1));
}

#[sqlx::test(migrations = false)]
async fn delete_removes_the_secret_and_every_version(pool: PgPool) {
    let org = organisation(&pool).await;
    let (id, _) = set(&pool, org, "token", b"a").await;
    set(&pool, org, "token", b"b").await;
    set(&pool, org, "kept", b"c").await;
    changes::delete(&pool, id).await.unwrap();
    assert!(
        secrets::versions(&pool, org, "token")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        secrets::versions(&pool, org, "kept").await.unwrap().len(),
        1
    );
    assert_eq!(set(&pool, org, "token", b"again").await.1, 1);
}

#[sqlx::test(migrations = false)]
async fn prune_keeps_the_newest_and_the_pinned_versions(pool: PgPool) {
    let org = organisation(&pool).await;
    let mut id = Uuid::nil();
    for value in 1..=8u8 {
        id = set(&pool, org, "rotated", &[value]).await.0;
    }
    assert_eq!(
        changes::prune(&pool, id, 3, &[2]).await.unwrap(),
        [1, 3, 4, 5]
    );
    let left = secrets::versions(&pool, org, "rotated").await.unwrap();
    assert_eq!(
        left.iter().map(|m| m.version).collect::<Vec<_>>(),
        [8, 7, 6, 2]
    );
    assert!(changes::prune(&pool, id, 3, &[2]).await.unwrap().is_empty());
}
