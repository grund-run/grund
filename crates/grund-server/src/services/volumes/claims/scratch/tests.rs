use chrono::{Duration, Utc};
use grund_domain::volume::{Lease, VolumeEvent};
use grund_store::{volume_claims::Consumer, volumes::apply_volume};
use uuid::Uuid;

use super::admits;

fn consumer(stack: Option<&str>) -> Consumer {
    Consumer {
        app_name: "rehearsal-db".into(),
        stack_id: stack.map(|_| Uuid::now_v7()),
        stack_name: stack.map(str::to_owned),
        service: stack.map(|_| "db".to_owned()),
    }
}

#[sqlx::test(migrations = false)]
async fn only_the_scratch_stack_its_lease_names_claims_a_copy(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    grund_store::migrate(&pool).await?;
    let (org, copy, plain) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let at = Utc::now();
    let mut conn = pool.acquire().await?;
    for volume in [copy, plain] {
        let requested = VolumeEvent::Requested {
            organisation_id: org,
            app_id: volume,
            name: "data".into(),
            path: "/data".into(),
            source: None,
            backup: false,
            size_gib: None,
            requested_at: at,
        };
        apply_volume(volume, 1, &requested, &mut conn).await?;
    }
    let lease = Lease {
        source_volume_id: plain,
        snapshot_id: "a".repeat(64),
        stack: "rehearsal".into(),
        expires_at: at + Duration::hours(1),
        actor: Uuid::now_v7(),
    };
    let leased = VolumeEvent::Leased {
        lease,
        leased_at: at,
    };
    apply_volume(copy, 2, &leased, &mut conn).await?;
    admits(&mut conn, (org, copy), &consumer(Some("rehearsal"))).await?;
    for other in [consumer(Some("production")), consumer(None)] {
        let refused = admits(&mut conn, (org, copy), &other).await.unwrap_err();
        assert!(
            refused.to_string().contains("only that stack may claim it"),
            "{refused}"
        );
    }
    admits(&mut conn, (org, plain), &consumer(Some("production"))).await?;
    Ok(())
}
