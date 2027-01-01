use sqlx::PgPool;

type Ledger = Vec<(i64, Vec<u8>)>;

async fn ledger(pool: &PgPool) -> Ledger {
    sqlx::query_as("SELECT version,checksum FROM _sqlx_migrations WHERE success ORDER BY version")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = false)]
async fn migration_61_applies_after_the_native_mire_62_ledger(pool: PgPool) {
    let native = sqlx::migrate::Migrator::with_migrations(
        grund_store::MIGRATOR
            .iter()
            .filter(|migration| migration.version != 61)
            .cloned()
            .collect(),
    );
    native.run(&pool).await.unwrap();
    let before = ledger(&pool).await;
    assert!(before.iter().any(|(version, _)| *version == 62));
    assert!(!before.iter().any(|(version, _)| *version == 61));

    grund_store::migrate(&pool).await.unwrap();
    let mut after = ledger(&pool).await;
    assert!(after.iter().any(|(version, _)| *version == 61));
    after.retain(|(version, _)| *version != 61);
    assert_eq!(after, before);
    let seal: Option<i16> = sqlx::query_scalar(
        "SELECT column_default::text::smallint FROM information_schema.columns \
         WHERE table_name='grund_volume_backup_configs' AND column_name='credential_seal'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(seal, Some(1));
}
