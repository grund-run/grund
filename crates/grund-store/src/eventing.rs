//! Partitioned event decisions with an atomic SQL visibility boundary.
//! Prepared business rows remain invisible until every key has a durable
//! receipt. Recovery completes the same decisions; it never re-runs commands.
mod decision;
mod journal;
mod keys;

use std::{collections::BTreeMap, sync::Arc};

use grund_domain::{
    account::Account, agent_updates::AgentUpdates, app::App, custom_domain::Domain,
    machine::Machine, organisation::Organisation, run::Run, stack::Stack, volume::Volume,
};
use mire::{
    Aggregate, Database, EventData, EventMetadata, Snapshot,
    import::{FirstEvent, KeyMap},
    publication::PublisherConfig,
    routing::{PartitionKey, TenantId},
    store::{EventStore, StoreError, StreamId},
};
use sqlx::{
    ConnectOptions, PgConnection, PgPool, Postgres, Transaction,
    postgres::{PgPoolOptions, PgSslMode},
};
use tokio::sync::OnceCell;

use decision::{Change, Codec};

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Native(#[from] StoreError),
    #[error(transparent)]
    Connection(#[from] mire::DatabaseError),
    #[error(transparent)]
    Identity(#[from] mire::store::InvalidId),
    #[error(transparent)]
    Routing(#[from] mire::routing::RoutingError),
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
    #[error("event version conflict")]
    Conflict,
    #[error("invalid or unregistered event decision: {0}")]
    Invalid(&'static str),
    #[error("unresolved native decision: {0}")]
    Pending(String),
}

struct Shared {
    pool: PgPool,
    control: PgPool,
    database: OnceCell<Database>,
    native: OnceCell<EventStore>,
}

#[derive(Clone)]
pub struct Log {
    shared: Arc<Shared>,
    codecs: Arc<BTreeMap<&'static str, Codec>>,
}

pub struct Loaded<A> {
    pub state: A,
    pub version: i64,
}

fn tenant() -> TenantId {
    TenantId::new("grund").expect("valid tenant")
}

pub async fn lock_stream(connection: &mut PgConnection, stream: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 847215))")
        .bind(stream)
        .execute(connection)
        .await?;
    Ok(())
}

impl Log {
    pub fn new(pool: PgPool) -> Self {
        let control = PgPoolOptions::new()
            .max_connections(4)
            .after_release(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SELECT pg_advisory_unlock_all()")
                        .execute(conn)
                        .await?;
                    Ok(true)
                })
            })
            .connect_lazy_with((*pool.connect_options()).clone());
        let mut log = Self {
            shared: Arc::new(Shared {
                pool,
                control,
                database: OnceCell::new(),
                native: OnceCell::new(),
            }),
            codecs: Arc::default(),
        };
        log.register_snapshot::<Account>();
        log.register_snapshot::<AgentUpdates>();
        log.register_snapshot::<App>();
        log.register_snapshot::<Domain>();
        log.register_snapshot::<Machine>();
        log.register_snapshot::<Organisation>();
        log.register_snapshot::<Stack>();
        log.register_snapshot::<Volume>();
        log.register_snapshot::<Run>();
        log
    }

    pub fn register<A: Aggregate + 'static>(&mut self) {
        Arc::make_mut(&mut self.codecs).insert(A::stream_category(), decision::plain::<A>);
    }

    pub fn register_snapshot<A: Snapshot + 'static>(&mut self) {
        Arc::make_mut(&mut self.codecs).insert(A::stream_category(), decision::snapshot::<A>);
    }

    pub fn pool(&self) -> &PgPool {
        &self.shared.pool
    }

    pub async fn database(&self) -> Result<&Database, Failure> {
        self.shared
            .database
            .get_or_try_init(|| async {
                let options = self.pool().connect_options();
                let mut url = options.to_url_lossy();
                let root = url
                    .query_pairs()
                    .find(|(k, _)| k == "sslrootcert")
                    .map(|(_, v)| v.into_owned());
                if url
                    .query_pairs()
                    .any(|(k, _)| matches!(k.as_ref(), "sslcert" | "sslkey"))
                {
                    return Err(Failure::Invalid(
                        "Mire cannot use client certificate authentication",
                    ));
                }
                url.set_query(None);
                url.query_pairs_mut()
                    .append_pair("application_name", "grund-mire");
                if let Some(value) = options.get_options() {
                    url.query_pairs_mut().append_pair("options", value);
                    let query = url.query().unwrap().replace('+', "%20");
                    url.set_query(Some(&query));
                }
                let mut db = Database::connect(url.as_str())?
                    .with_schema("public")?
                    .with_max_connections(12);
                if !matches!(
                    options.get_ssl_mode(),
                    PgSslMode::Disable | PgSslMode::Allow | PgSslMode::Prefer
                ) || root.is_some()
                {
                    let root = root.ok_or(Failure::Invalid("Mire TLS requires sslrootcert"))?;
                    let pem = std::fs::read(root).map_err(sqlx::Error::Io)?;
                    db = db.with_tls_root_certificates(&pem)?;
                }
                Ok(db)
            })
            .await
    }

    pub async fn native(&self) -> Result<&EventStore, Failure> {
        self.shared
            .native
            .get_or_try_init(|| {
                Box::pin(async {
                    Ok(EventStore::connect(self.database().await?)
                        .await?
                        .opened()
                        .await?)
                })
            })
            .await
    }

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

    pub async fn begin(&self) -> Result<Batch<'_>, Failure> {
        let store = self.native().await?;
        Ok(Batch {
            store,
            log: self,
            tx: self.pool().begin().await?,
            reads: BTreeMap::new(),
            changes: BTreeMap::new(),
            extra: BTreeMap::new(),
        })
    }

    pub async fn load<A: Aggregate + 'static>(
        &self,
        local: &str,
    ) -> Result<Option<Loaded<A>>, Failure> {
        let mut batch = self.begin().await?;
        let loaded = batch.load::<A>(local).await?;
        batch.tx.commit().await?;
        Ok((loaded.version > 0).then_some(loaded))
    }

    pub async fn load_snapshotted<A: Snapshot + 'static>(
        &self,
        local: &str,
    ) -> Result<Option<Loaded<A>>, Failure> {
        let mut batch = self.begin().await?;
        let loaded = batch.load_snapshotted::<A>(local).await?;
        batch.tx.commit().await?;
        Ok((loaded.version > 0).then_some(loaded))
    }
}

pub struct Batch<'a> {
    log: &'a Log,
    store: &'a EventStore,
    tx: Transaction<'static, Postgres>,
    reads: BTreeMap<String, (Option<String>, i64)>,
    changes: BTreeMap<String, Change>,
    extra: BTreeMap<&'static str, Codec>,
}

impl Batch<'_> {
    pub fn sql(&mut self) -> &mut Transaction<'static, Postgres> {
        &mut self.tx
    }
    pub fn has_changes(&self) -> bool {
        !self.changes.is_empty()
    }

    async fn route(&mut self, id: &StreamId) -> Result<Option<PartitionKey>, Failure> {
        if !self.reads.contains_key(id.as_str()) {
            lock_stream(&mut self.tx, id.as_str()).await?;
            let row:Option<(String,i64)>=sqlx::query_as("SELECT partition_key,version FROM mire_streams WHERE tenant='grund' AND stream_id=$1")
                .bind(id.as_str()).fetch_optional(&mut *self.tx).await?;
            self.reads.insert(
                id.as_str().to_owned(),
                row.map_or((None, 0), |(key, v)| (Some(key), v)),
            );
        }
        Ok(self.reads[id.as_str()]
            .0
            .as_deref()
            .map(PartitionKey::new)
            .transpose()?)
    }

    fn overlay<A: Aggregate>(
        &self,
        id: &StreamId,
        mut state: A,
        mut version: i64,
    ) -> Result<Loaded<A>, Failure> {
        if self.reads[id.as_str()].1 != version {
            return Err(Failure::Conflict);
        }
        if let Some(change) = self.changes.get(id.as_str()) {
            for event in &change.events {
                state.apply(&serde::Deserialize::deserialize(event)?);
                version += 1;
            }
        }
        Ok(Loaded { state, version })
    }

    pub async fn load<A: Aggregate + 'static>(
        &mut self,
        local: &str,
    ) -> Result<Loaded<A>, Failure> {
        let id = StreamId::for_aggregate(A::stream_category(), local)?;
        let Some(key) = self.route(&id).await? else {
            return self.overlay(&id, A::default(), 0);
        };
        let root = Box::pin(self.store.load::<A>(&tenant(), &key, &id, None))
            .await?
            .root;
        self.overlay(&id, root.state, root.version.to_sql())
    }

    pub async fn load_snapshotted<A: Snapshot + 'static>(
        &mut self,
        local: &str,
    ) -> Result<Loaded<A>, Failure> {
        let id = StreamId::for_aggregate(A::stream_category(), local)?;
        let Some(key) = self.route(&id).await? else {
            return self.overlay(&id, A::default(), 0);
        };
        let root = Box::pin(self.store.load_snapshotted::<A>(&tenant(), &key, &id, None))
            .await?
            .root;
        self.overlay(&id, root.state, root.version.to_sql())
    }

    pub fn stage<A: Aggregate + 'static>(
        &mut self,
        local: &str,
        base: i64,
        events: &[A::Event],
        metadata: EventMetadata,
    ) -> Result<(), Failure> {
        let Some(first) = events.first() else {
            return Ok(());
        };
        let category = A::stream_category();
        let stream = StreamId::for_aggregate(category, local)?;
        let (key, head) = self
            .reads
            .get(stream.as_str())
            .ok_or(Failure::Invalid("unlocked stream"))?;
        let data = events
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(change) = self.changes.get_mut(stream.as_str()) {
            if change.base + change.events.len() as i64 != base || change.metadata != metadata {
                return Err(Failure::Conflict);
            }
            change.events.extend(data);
            return Ok(());
        }
        if base != *head {
            return Err(Failure::Conflict);
        }
        let key = match key {
            Some(key) => key.clone(),
            None => keys::Grund
                .partition_key(&FirstEvent {
                    category,
                    stream_id: stream.as_str(),
                    event_type: first.event_type(),
                    data: &data[0],
                })
                .ok_or(Failure::Invalid("missing immutable stream owner"))?
                .as_str()
                .to_owned(),
        };
        if !self.log.codecs.contains_key(category) {
            self.extra.insert(category, decision::plain::<A>);
        }
        self.changes.insert(
            stream.as_str().to_owned(),
            Change {
                key,
                category: category.to_owned(),
                base,
                events: data,
                metadata,
            },
        );
        Ok(())
    }

    pub async fn commit(self) -> Result<(), Failure> {
        if self.changes.is_empty() {
            self.tx.commit().await?;
            return Ok(());
        }
        Box::pin(self.persist()).await
    }
}
