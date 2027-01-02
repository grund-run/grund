use grund_domain::app::App;

use super::super::credential_tests::{launch, membership, registry, state};
use super::*;

async fn redeploy(
    apps: &Apps,
    (owner, org): (Uuid, Uuid),
    name: &str,
    times: u32,
) -> anyhow::Result<()> {
    let spec = apps.releases(org, name).await?[0].spec.0.clone();
    for _ in 0..times {
        let change = Change {
            copies: None,
            spec: spec.clone(),
            detect_port: None,
            secrets: Vec::new(),
            same_image: true,
        };
        apps.change(owner, org, name, change).await?;
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_rollback_reaches_a_release_the_app_state_no_longer_keeps(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let registry = registry::FakeRegistry::start().await?;
    let state = state(pool, &registry).await?;
    let apps = state.apps();
    let (org, owner) = (Uuid::now_v7(), Uuid::now_v7());
    membership(&state, org, owner, "owner").await?;
    let first = launch(&state, &registry, owner, org, "redis", "redis").await?;
    redeploy(&apps, (owner, org), "redis", 11).await?;
    let app = state
        .events
        .load_snapshotted::<App>(&first.app_id.to_string())
        .await?
        .unwrap()
        .state;
    assert_eq!(app.latest_release().map(|r| r.number), Some(12));
    assert!(app.release(2).is_none(), "release 2 left the state");
    assert!(
        app.releases.len() < 6,
        "kept {:?}",
        app.releases.iter().map(|r| r.number).collect::<Vec<_>>()
    );

    let listed = apps.releases(org, "redis").await?;
    assert_eq!(
        listed.len(),
        12,
        "the release list still shows every release"
    );
    let rolled = apps.rollback(owner, org, "redis", 2).await?;
    assert_eq!((rolled.number, rolled.rollback_of), (13, Some(2)));
    assert_eq!(rolled.spec.0, listed[10].spec.0);
    assert_eq!(rolled.image_digest, listed[10].image_digest);
    assert!(matches!(
        apps.rollback(owner, org, "redis", 14).await,
        Err(AppsError::ReleaseNotFound)
    ));
    Ok(())
}
