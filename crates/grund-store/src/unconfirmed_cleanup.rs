//! When the automatic removal of unconfirmed sign-ups became active
//! (grund-docs design/signup-protection.md §5). It is recorded once, on its
//! first pass, and it removes only sign-ups registered since. The backlog
//! from before goes only through the operator's command.

use chrono::{DateTime, Utc};
use sqlx::PgPool;

/// When the removal became active, recording now if it never was. The
/// second result is whether this call recorded it.
pub async fn activate(pool: &PgPool) -> Result<(DateTime<Utc>, bool), sqlx::Error> {
    let recorded: Option<DateTime<Utc>> = sqlx::query_scalar(
        "INSERT INTO grund_unconfirmed_cleanup (active_since) VALUES (clock_timestamp()) \
         ON CONFLICT (singleton) DO NOTHING RETURNING active_since",
    )
    .fetch_optional(pool)
    .await?;
    if let Some(since) = recorded {
        return Ok((since, true));
    }
    let since = sqlx::query_scalar("SELECT active_since FROM grund_unconfirmed_cleanup")
        .fetch_one(pool)
        .await?;
    Ok((since, false))
}
