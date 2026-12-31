//! An organisation's secrets (grund-docs design/org-secrets.md): an id per
//! name and envelope-encrypted versions. The store never sees a plaintext
//! value or a KEK; callers seal before [`insert`] and open [`stored`]'s.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// One version's ciphertext and its wrapped data key.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Envelope {
    pub kek_id: String,
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// One stored version, sealed, with what its sealing is bound to.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Stored {
    pub secret_id: Uuid,
    pub version: i32,
    #[sqlx(flatten)]
    pub envelope: Envelope,
}

/// What may be read about a version: never its value.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Metadata {
    pub name: String,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    /// The account that set it, by name.
    pub created_by: Option<String>,
}

/// Serialises changes to one organisation's secrets until the transaction ends.
pub async fn lock(executor: impl PgExecutor<'_>, organisation_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("grund-organisation-secrets:{organisation_id}"))
        .execute(executor)
        .await
        .map(drop)
}

/// Stores the next version of `name`, creating the secret when it is new.
/// `seal` receives the secret's id and the version, which the sealing binds.
pub async fn insert(
    connection: &mut PgConnection,
    organisation_id: Uuid,
    name: &str,
    seal: impl FnOnce(Uuid, i32) -> Envelope,
    created_by: Uuid,
) -> Result<(Uuid, i32, DateTime<Utc>), sqlx::Error> {
    lock(&mut *connection, organisation_id).await?;
    let secret_id: Uuid = sqlx::query_scalar(
        "INSERT INTO grund_organisation_secrets (secret_id, organisation_id, name, created_by) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (organisation_id, name) \
         DO UPDATE SET name = EXCLUDED.name RETURNING secret_id",
    )
    .bind(Uuid::now_v7())
    .bind(organisation_id)
    .bind(name)
    .bind(created_by)
    .fetch_one(&mut *connection)
    .await?;
    let version: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(version), 0) + 1 FROM grund_organisation_secret_versions WHERE secret_id = $1",
    )
    .bind(secret_id)
    .fetch_one(&mut *connection)
    .await?;
    let envelope = seal(secret_id, version);
    let at = sqlx::query_scalar(
        "INSERT INTO grund_organisation_secret_versions \
         (secret_id, version, kek_id, wrapped_dek, ciphertext, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING created_at",
    )
    .bind(secret_id)
    .bind(version)
    .bind(envelope.kek_id)
    .bind(envelope.wrapped_dek)
    .bind(envelope.ciphertext)
    .bind(created_by)
    .fetch_one(connection)
    .await?;
    Ok((secret_id, version, at))
}

macro_rules! metadata {
    ($($tail:literal),*) => {
        concat!(
            "SELECT s.name, v.version, v.created_at, a.username AS created_by \
             FROM grund_organisation_secrets s \
             JOIN grund_organisation_secret_versions v ON v.secret_id = s.secret_id \
             LEFT JOIN grund_accounts a ON a.account_id = v.created_by ",
            $($tail),*
        )
    };
}

/// The newest version of each of the organisation's secrets, by name.
pub async fn list(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<Metadata>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT DISTINCT ON (name) * FROM (",
        metadata!("WHERE s.organisation_id = $1"),
        ") m ORDER BY name, version DESC"
    ))
    .bind(organisation_id)
    .fetch_all(executor)
    .await
}

/// Every stored version of one secret, newest first.
pub async fn versions(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Vec<Metadata>, sqlx::Error> {
    sqlx::query_as(metadata!(
        "WHERE s.organisation_id = $1 AND s.name = $2 ORDER BY v.version DESC"
    ))
    .bind(organisation_id)
    .bind(name)
    .fetch_all(executor)
    .await
}

/// One version of a secret, or its newest when `version` is `None`, sealed.
pub async fn stored(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
    version: Option<i32>,
) -> Result<Option<Stored>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.secret_id, v.version, v.kek_id, v.wrapped_dek, v.ciphertext \
         FROM grund_organisation_secrets s \
         JOIN grund_organisation_secret_versions v ON v.secret_id = s.secret_id \
         WHERE s.organisation_id = $1 AND s.name = $2 AND ($3::int IS NULL OR v.version = $3) \
         ORDER BY v.version DESC LIMIT 1",
    )
    .bind(organisation_id)
    .bind(name)
    .bind(version)
    .fetch_optional(executor)
    .await
}
