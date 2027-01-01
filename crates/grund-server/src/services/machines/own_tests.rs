use std::{future::Future, pin::Pin, sync::Arc};

use chrono::Utc;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    extension::Extension,
    services::machines::{MachinesState, MintOutcome},
    state::State,
};

struct Silent;

impl Extension for Silent {
    fn name(&self) -> &'static str {
        "silent"
    }

    fn routes(&self) -> axum::Router<State> {
        axum::Router::new()
    }
}

struct Refusing;

impl Extension for Refusing {
    fn name(&self) -> &'static str {
        "refusing"
    }

    fn routes(&self) -> axum::Router<State> {
        axum::Router::new()
    }

    fn own_machine_enrolment<'a>(
        &'a self,
        _state: &'a State,
        _connection: &'a mut PgConnection,
        _organisation_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }
}

async fn organisation(state: &State) -> anyhow::Result<Uuid> {
    let org = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO grund_organisations (organisation_id,slug,kind,created_at,stream_version) \
         VALUES ($1,$2,'personal',clock_timestamp(),1)",
    )
    .bind(org)
    .bind("own-machines")
    .execute(&state.pool)
    .await?;
    Ok(org)
}

async fn enrolled_machine(state: &State, org: Uuid) -> anyhow::Result<Uuid> {
    let machine_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO grund_machines (machine_id,pool,home_organisation_id,name,state,public_key, \
           pool_organisation_id,pool_name,minted_by,registered_at,key_registered_at,stream_version) \
         VALUES ($1,'organisation',$2,'machine','active',$3,$2,'machine','test', \
           clock_timestamp(),clock_timestamp(),1)",
    )
    .bind(machine_id)
    .bind(org)
    .bind("c".repeat(64))
    .execute(&state.pool)
    .await?;
    Ok(machine_id)
}

async fn open_codes(state: &State, org: Uuid) -> anyhow::Result<i64> {
    Ok(
        grund_store::machines::open_tokens(&state.pool, "organisation", Some(org), Utc::now())
            .await?,
    )
}

#[sqlx::test(migrations = false)]
async fn own_machines_are_admitted_without_an_extension_or_with_one_that_keeps_the_default(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let mut state = crate::services::agents::tests::state(pool).await;
    let org = organisation(&state).await?;
    let account = Uuid::now_v7();
    assert!(matches!(
        state.machines().mint_own(org, "first", 0, account).await?,
        Some(MintOutcome::Minted(_))
    ));
    state.extensions = Arc::new(vec![Arc::new(Silent)]);
    assert!(state.own_machine_enrolment(org).await?);
    assert!(matches!(
        state.machines().mint_own(org, "second", 0, account).await?,
        Some(MintOutcome::Minted(_))
    ));
    assert_eq!(open_codes(&state, org).await?, 2);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_refusal_mints_nothing_and_leaves_enrolled_machines_and_issued_codes_alone(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let mut state = crate::services::agents::tests::state(pool).await;
    let org = organisation(&state).await?;
    let account = Uuid::now_v7();
    let machine_id = enrolled_machine(&state, org).await?;
    let before = grund_store::machines::machine(&state.pool, machine_id).await?;
    assert!(matches!(
        state.machines().mint_own(org, "issued", 0, account).await?,
        Some(MintOutcome::Minted(_))
    ));
    state.extensions = Arc::new(vec![Arc::new(Silent), Arc::new(Refusing)]);
    assert!(!state.own_machine_enrolment(org).await?);
    assert!(
        state
            .machines()
            .mint_own(org, "new", 0, account)
            .await?
            .is_none()
    );
    assert_eq!(open_codes(&state, org).await?, 1);
    let after = grund_store::machines::machine(&state.pool, machine_id).await?;
    assert_eq!(
        before.map(|row| (row.state, row.pool)),
        after.map(|row| (row.state, row.pool)),
    );
    Ok(())
}
