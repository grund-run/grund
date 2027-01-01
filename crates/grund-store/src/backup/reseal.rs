use sqlx::PgPool;

use super::{BackupConfig, config_columns};

pub async fn sealed_under(
    pool: &PgPool,
    seal: i16,
    limit: i64,
) -> Result<Vec<BackupConfig>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", config_columns!(), " FROM grund_volume_backup_configs WHERE credential_seal=$1 ORDER BY created_at,organisation_id,volume_id LIMIT $2"))
        .bind(seal).bind(limit).fetch_all(pool).await
}

pub async fn reseal(pool: &PgPool, c: &BackupConfig, from: i16) -> Result<bool, sqlx::Error> {
    let rows = sqlx::query("UPDATE grund_volume_backup_configs SET sealed_access_key=$4,sealed_secret=$5,sealed_password=$6,sealed_session=$7,credential_seal=$8 WHERE organisation_id=$1 AND volume_id=$2 AND version=$3 AND credential_seal=$9")
        .bind(c.organisation_id).bind(c.volume_id).bind(c.version)
        .bind(&c.sealed_access_key).bind(&c.sealed_secret).bind(&c.sealed_password).bind(&c.sealed_session)
        .bind(c.credential_seal).bind(from)
        .execute(pool).await?;
    Ok(rows.rows_affected() == 1)
}

#[cfg(test)]
mod tests;
