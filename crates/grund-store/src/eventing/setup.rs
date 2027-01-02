use mire::{publication::PublisherConfig, store::EventStore};

use super::Log;

impl Log {
    pub async fn prepare(&self) -> anyhow::Result<()> {
        let db = self.database().await?;
        EventStore::connect(db).await?;
        mire::projection::prepare_sink(db).await?;
        let mut tx = self.pool().begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(847217)")
            .execute(&mut *tx)
            .await?;
        let legacy: bool = sqlx::query_scalar("SELECT to_regclass('public.es_events') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
        if legacy {
            let populated: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM es_events)")
                .fetch_one(&mut *tx)
                .await?;
            if populated {
                let ready:bool=sqlx::query_scalar("SELECT EXISTS (SELECT FROM mire_import WHERE tenant='grund' AND phase='opened') AND to_regclass('public.grund_model_cursors') IS NOT NULL").fetch_one(&mut *tx).await?;
                anyhow::ensure!(
                    ready,
                    "legacy events require a verified, fenced Grund import before startup"
                );
            }
        }
        sqlx::query("CREATE TABLE IF NOT EXISTS grund_model_cursors (
            subscription text NOT NULL, partition smallint NOT NULL CHECK(partition BETWEEN 0 AND 1023),
            cursor jsonb NOT NULL, PRIMARY KEY (subscription,partition))").execute(&mut *tx).await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS grund_pending_decisions (
            id uuid PRIMARY KEY, business_xid xid8 NOT NULL, payload bytea NOT NULL,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp())",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn publisher_config(&self) -> anyhow::Result<PublisherConfig> {
        let name: String = sqlx::query_scalar(
            "SELECT p.slot_name FROM mire_publication p
             JOIN pg_replication_slots s ON s.slot_name=p.slot_name AND s.database=current_database()
             JOIN pg_publication q ON q.pubname=p.slot_name
             WHERE p.singleton AND p.writer_lineage=mire_writer_lineage()
               AND s.slot_type='logical' AND s.plugin='pgoutput' AND s.wal_status<>'lost'",
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or_else(|| anyhow::anyhow!("verify Mire writer lineage, publication and replication slot before serving"))?;
        Ok(PublisherConfig::new(self.database().await?, &name, &name)?)
    }

    pub async fn provision(&self) -> anyhow::Result<()> {
        let mut turn = self.shared.control.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(847218)")
            .execute(&mut *turn)
            .await?;
        let (configured, writer, installed): (bool, bool, bool) = sqlx::query_as(
            "SELECT current_setting('max_prepared_transactions')::int > 0
                    AND current_setting('wal_level')='logical',
                    rolreplication OR rolsuper,
                    EXISTS (SELECT FROM mire_publication)
             FROM pg_roles WHERE rolname=current_user",
        )
        .fetch_one(&mut *turn)
        .await?;
        anyhow::ensure!(
            configured,
            "Grund requires wal_level=logical and max_prepared_transactions > 0"
        );
        anyhow::ensure!(writer, "the Mire publisher requires replication access");
        if !installed {
            let db = self.database().await?;
            mire::publication::install_slot(db, &PublisherConfig::for_database(db)?).await?;
        }
        self.publisher_config().await?;
        self.native().await?;
        turn.commit().await?;
        self.recover().await?;
        Ok(())
    }
}
