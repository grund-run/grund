use chrono::Utc;
use grund_config::names::Username;
use grund_domain::account::{Account, AccountEvent, RegistrationMethod};
use mire::EventMetadata;
use sqlx::PgPool;
use uuid::Uuid;

use super::Log;

#[sqlx::test(migrations = false)]
async fn lost_ack_between_keys_keeps_credentials_hidden_and_recovers_once(
    pool: PgPool,
) -> anyhow::Result<()> {
    crate::migrate(&pool).await?;
    let log = Log::new(pool.clone());
    let mut batch = log.begin().await?;
    let mut ids = Vec::new();
    for name in ["north", "south"] {
        let id = Uuid::now_v7();
        let local = id.to_string();
        let root = batch.load::<Account>(&local).await?;
        let event = AccountEvent::Registered {
            username: Username::parse(name).unwrap(),
            organisation_id: Uuid::now_v7(),
            method: RegistrationMethod::Password,
            registered_at: Utc::now(),
        };
        batch.stage::<Account>(
            &local,
            root.version,
            std::slice::from_ref(&event),
            EventMetadata::new(),
        )?;
        assert_eq!(batch.load::<Account>(&local).await?.version, 1);
        crate::projections::apply_account(id, 1, &event, batch.sql()).await?;
        ids.push(id);
    }
    let (_, mut control, mut parts) = batch.prepare().await?;
    assert_eq!(parts.len(), 2);
    log.append(vec![parts.remove(0)]).await?;
    let counts = || {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM mire_events),
        (SELECT count(*) FROM grund_accounts),(SELECT count(*) FROM grund_pending_decisions)",
        )
        .fetch_one(&pool)
    };
    assert_eq!(counts().await?, (1, 0, 1));
    for id in &ids {
        let free: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,847215))")
                .bind(format!("grund-account-{id}"))
                .fetch_one(&pool)
                .await?;
        assert!(!free);
    }
    control.close_on_drop();
    control.close().await?;
    let restarted = Log::new(pool.clone());
    tokio::try_join!(restarted.recover(), log.recover())?;
    restarted.recover().await?;
    assert_eq!(counts().await?, (2, 2, 0));
    for id in ids {
        assert_eq!(
            restarted
                .load::<Account>(&id.to_string())
                .await?
                .unwrap()
                .version,
            1
        );
    }
    Ok(())
}
