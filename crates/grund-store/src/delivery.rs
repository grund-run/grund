//! Partitioned delivery to Grund's SQL read models. A model's rows and its
//! cursor commit together, before Mire acknowledges the page. A lost
//! acknowledgement therefore replays only the part not yet applied.

use mire::projection::{
    ApplyContext, ApplyError, AssignmentDomain, EventFilter, EventHandler, EventPage, ModelCursor,
    ProjectionRunner, Subscription, SubscriptionGeneration, SubscriptionId,
};
use mire::publication::SubscriptionCut;
use mire::store::ApplicationId;
use mire::{Aggregate, Database};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool, types::Json};

use crate::eventing::{Log, lock_stream};

/// One decoded event, including its category-qualified stream identity.
pub struct PageEvent<E> {
    pub event: E,
    pub version: i64,
    pub stream_id: String,
}

/// The event fold shared by synchronous writes and catch-up. Implementations
/// write through the supplied connection without committing the transaction.
pub trait Model: Send + Sync + 'static {
    type Aggregate: Aggregate + 'static;

    fn apply(
        &self,
        event: PageEvent<<Self::Aggregate as Aggregate>::Event>,
        connection: &mut PgConnection,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// Creates a member of the named assignment domain using Grund's imported
/// checkpoint namespace. All members of a domain run the same subscriptions.
pub fn runner(database: &Database, domain: &str) -> anyhow::Result<ProjectionRunner> {
    Ok(ProjectionRunner::new(
        database,
        database,
        ApplicationId::new("grund")?,
        AssignmentDomain::new(domain)?,
    ))
}

/// Continues a model from its imported cursor, or from the beginning for a
/// fresh installation or a new subscription identity.
pub fn subscribe(
    runner: ProjectionRunner,
    log: &Log,
    name: &str,
    model: impl Model,
) -> anyhow::Result<ProjectionRunner> {
    register(runner, log, name, model, None)
}

/// Starts a drained reaction strictly after the immutable import seal. The
/// publisher continues the imported partition log, so starting at zero would
/// repeat historical actions. A cut captured now would lose native writes
/// made since handover. Use Mire's canonical cut format with the actual log
/// event at every sealed boundary, including after legacy tables are retired.
pub async fn subscribe_after_import(
    runner: ProjectionRunner,
    log: &Log,
    name: &str,
    model: impl Model,
) -> anyhow::Result<ProjectionRunner> {
    let cut = sqlx::query_scalar::<_, Json<SubscriptionCut>>(
        r#"SELECT jsonb_build_object(
               'version', 1, 'store', s.incarnation, 'routing', s.routing_format,
               'histories', jsonb_build_object(i.incarnation::text,
                   (SELECT jsonb_agg(partition ORDER BY partition) FROM mire_routes)),
               'boundaries', (
                   SELECT COALESCE(jsonb_agg(jsonb_build_array(h.partition, h."offset", l.event_id)
                                             ORDER BY h.partition), '[]'::jsonb)
                   FROM jsonb_to_recordset(i.seal_heads) AS h(partition smallint, "offset" bigint)
                   LEFT JOIN mire_partition_log l ON l.partition = h.partition
                       AND l.incarnation = i.incarnation AND l.log_offset = h."offset"
                   WHERE h."offset" > 0))
           FROM mire_import i CROSS JOIN mire_store s"#,
    )
    .fetch_optional(log.pool())
    .await?;
    register(runner, log, name, model, cut.map(|Json(cut)| cut))
}

fn register<M: Model>(
    runner: ProjectionRunner,
    log: &Log,
    name: &str,
    model: M,
    cut: Option<SubscriptionCut>,
) -> anyhow::Result<ProjectionRunner> {
    let mut subscription = Subscription::new(
        SubscriptionId::new(name)?,
        SubscriptionGeneration::FIRST,
        EventFilter::Categories(vec![M::Aggregate::stream_category().into()]),
    )
    .with_coverage()
    .without_effects();
    if let Some(cut) = cut {
        subscription = subscription.starting_at(cut);
    }
    Ok(runner.subscribe(
        subscription,
        Delivery {
            pool: log.pool().clone(),
            model,
        },
    ))
}

struct Delivery<M> {
    pool: PgPool,
    model: M,
}

fn database_error(error: &sqlx::Error) -> ApplyError {
    if let Some(code) = error.as_database_error().and_then(|db| db.code())
        && (code.starts_with("22") || code.starts_with("23"))
    {
        return ApplyError::halt(format!("model invariant failed: {code}"));
    }
    ApplyError::retry("model database transaction failed")
}

fn model_error(error: anyhow::Error) -> ApplyError {
    match error.downcast_ref::<sqlx::Error>() {
        Some(error) => database_error(error),
        None => ApplyError::retry("model application failed"),
    }
}

impl<M: Model> EventHandler for Delivery<M> {
    async fn apply(
        &self,
        cx: &mut ApplyContext<'_>,
        page: EventPage<'_>,
    ) -> Result<(), ApplyError> {
        let mut tx = self.pool.begin().await.map_err(|e| database_error(&e))?;
        let name = cx.subscription().as_str();
        let partition = cx.partition().to_sql();
        sqlx::query(
            "INSERT INTO grund_model_cursors (subscription, partition, cursor)
             VALUES ($1, $2, 'null'::jsonb) ON CONFLICT DO NOTHING",
        )
        .bind(name)
        .bind(partition)
        .execute(&mut *tx)
        .await
        .map_err(|e| database_error(&e))?;
        let Json(saved) = sqlx::query_scalar::<_, Json<Option<ModelCursor>>>(
            "SELECT cursor FROM grund_model_cursors
             WHERE subscription = $1 AND partition = $2 FOR UPDATE",
        )
        .bind(name)
        .bind(partition)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| match error {
            sqlx::Error::ColumnDecode { .. } => ApplyError::halt("invalid model cursor"),
            _ => database_error(&error),
        })?;
        let resumed = cx.resume(page, saved.as_ref()).await?;
        for event in resumed.events() {
            if event.tenant().as_str() != "grund" {
                return Err(ApplyError::halt("unexpected model tenant"));
            }
            let stream_id = event.stream_id().as_str();
            lock_stream(&mut tx, stream_id)
                .await
                .map_err(|e| database_error(&e))?;
            let decoded = PageEvent {
                event: Deserialize::deserialize(event.data())
                    .map_err(|_| ApplyError::halt("invalid model event"))?,
                version: event.version().to_sql(),
                stream_id: stream_id.to_owned(),
            };
            self.model
                .apply(decoded, &mut tx)
                .await
                .map_err(model_error)?;
        }
        sqlx::query(
            "UPDATE grund_model_cursors SET cursor = $3
             WHERE subscription = $1 AND partition = $2",
        )
        .bind(name)
        .bind(partition)
        .bind(Json(resumed.cursor()))
        .execute(&mut *tx)
        .await
        .map_err(|e| database_error(&e))?;
        tx.commit().await.map_err(|e| database_error(&e))
    }
}
