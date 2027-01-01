use std::collections::BTreeMap;

use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use super::{Batch, Failure, Log};

#[cfg(test)]
mod tests;

async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<bool, Failure> {
    Ok(
        sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1::uuid::text, 847216))")
            .bind(id)
            .fetch_one(conn)
            .await?,
    )
}

async fn clear(conn: &mut PgConnection, id: Uuid) -> Result<(), Failure> {
    sqlx::query("DELETE FROM grund_pending_decisions WHERE id=$1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

async fn finish(conn: &mut PgConnection, id: Uuid) -> Result<(), Failure> {
    sqlx::query(AssertSqlSafe(format!("COMMIT PREPARED 'grund:{id}'")))
        .persistent(false)
        .execute(&mut *conn)
        .await?;
    clear(conn, id).await
}

impl Batch<'_> {
    pub(super) async fn persist(self) -> Result<(), Failure> {
        let log = self.log;
        let (id, mut control, parts) = self.prepare().await?;
        log.append(parts).await?;
        finish(&mut control, id).await
    }

    async fn prepare(
        mut self,
    ) -> Result<
        (
            Uuid,
            sqlx::pool::PoolConnection<sqlx::Postgres>,
            Vec<super::decision::Part>,
        ),
        Failure,
    > {
        let id = Uuid::now_v7();
        let parts = self.log.plan(id, &self.changes, &self.extra, false).await?;
        let xid: String = sqlx::query_scalar("SELECT pg_current_xact_id()::text")
            .fetch_one(&mut *self.tx)
            .await?;
        let mut control = self.log.shared.control.acquire().await?;
        if !lock(&mut control, id).await? {
            return Err(Failure::Conflict);
        }
        sqlx::query("INSERT INTO grund_pending_decisions(id,business_xid,payload) VALUES ($1,$2::text::xid8,$3)")
            .bind(id).bind(xid).bind(serde_json::to_vec(&self.changes)?).execute(&mut *control).await?;
        sqlx::query(AssertSqlSafe(format!("PREPARE TRANSACTION 'grund:{id}'")))
            .persistent(false)
            .execute(&mut *self.tx)
            .await?;
        sqlx::query("BEGIN").execute(&mut *self.tx).await?;
        self.tx.rollback().await?;
        Ok((id, control, parts))
    }
}

impl Log {
    /// Finish prepared operations even if the original client lost its receipt.
    /// Never discard an in-flight intent or replay one without its prepared SQL.
    pub async fn recover(&self) -> anyhow::Result<()> {
        let ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM grund_pending_decisions ORDER BY created_at")
                .fetch_all(&self.shared.control)
                .await?;
        for id in ids {
            self.resolve(id).await?;
        }
        Ok(())
    }

    async fn resolve(&self, id: Uuid) -> Result<(), Failure> {
        let mut conn = self.shared.control.acquire().await?;
        if !lock(&mut conn, id).await? {
            return Ok(());
        }
        let row: Option<(Vec<u8>, Option<String>, bool)> = sqlx::query_as(
            "SELECT payload,pg_xact_status(business_xid),EXISTS (
                SELECT FROM pg_prepared_xacts WHERE database=current_database()
                  AND gid='grund:'||id::text AND transaction=business_xid::xid)
             FROM grund_pending_decisions WHERE id=$1",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((payload, status, prepared)) = row else {
            return Ok(());
        };
        if !prepared {
            return match status.as_deref() {
                Some("committed" | "aborted") => clear(&mut conn, id).await,
                Some("in progress") => Ok(()),
                _ => Err(Failure::Invalid("unresolved transaction history")),
            };
        }
        let changes = serde_json::from_slice(&payload)?;
        let parts = self.plan(id, &changes, &BTreeMap::new(), true).await?;
        self.append(parts).await?;
        finish(&mut conn, id).await
    }
}
