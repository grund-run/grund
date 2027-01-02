//! Partitioned event decisions with an atomic SQL visibility boundary.
//! Prepared business rows remain invisible until every key has a durable
//! receipt. Recovery completes the same decisions; it never re-runs commands.
mod batch;
mod connect;
mod decision;
mod failure;
mod journal;
mod keys;
mod observe;
mod setup;
mod stage;
mod states;
mod tail;

pub use batch::Batch;
pub use failure::Failure;

use std::{collections::BTreeMap, sync::Arc};

use grund_domain::{
    account::Account, agent_updates::AgentUpdates, app::App, custom_domain::Domain,
    machine::Machine, organisation::Organisation, run::Run, stack::Stack, volume::Volume,
};
use mire::{Aggregate, Database, Snapshot, routing::TenantId, store::EventStore};
use sqlx::{PgConnection, PgPool, postgres::PgPoolOptions};
use tokio::sync::OnceCell;

use decision::Codec;

struct Shared {
    pool: PgPool,
    control: PgPool,
    database: OnceCell<Database>,
    native: OnceCell<EventStore>,
    states: states::States,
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
                states: states::States::default(),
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

    pub async fn begin(&self) -> Result<Batch<'_>, Failure> {
        let store = self.native().await?;
        Ok(Batch {
            store,
            log: self,
            tx: self.pool().begin().await?,
            reads: BTreeMap::new(),
            changes: BTreeMap::new(),
            extra: BTreeMap::new(),
            locking: true,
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

#[cfg(test)]
mod replay_bench_shape;
#[cfg(test)]
mod replay_bench_tests;
