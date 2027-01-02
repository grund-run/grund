use chrono::{Duration, Utc};
use grund_domain::volume::{Lease, VolumeEvent};
use uuid::Uuid;

use super::*;
use crate::volumes::apply_volume;

fn requested(org: Uuid, id: Uuid, name: &str) -> [VolumeEvent; 2] {
    let at = Utc::now();
    [
        VolumeEvent::Requested {
            organisation_id: org,
            app_id: id,
            name: "data".into(),
            path: "/data".into(),
            source: None,
            backup: false,
            size_gib: None,
            requested_at: at,
        },
        VolumeEvent::Named {
            name: name.into(),
            named_at: at,
        },
    ]
}

fn leased(source: Uuid, expires_in: Duration) -> VolumeEvent {
    VolumeEvent::Leased {
        lease: Lease {
            source_volume_id: source,
            snapshot_id: "a".repeat(64),
            stack: "rehearsal".into(),
            expires_at: Utc::now() + expires_in,
            actor: Uuid::from_u128(7),
        },
        leased_at: Utc::now(),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn a_lease_projects_a_live_copy_found_by_name_stack_and_expiry(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (org, source, copy) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let mut conn = pool.acquire().await?;
    for (version, event) in requested(org, source, "shop-db-data").iter().enumerate() {
        apply_volume(source, version as i64 + 1, event, &mut conn).await?;
    }
    let mut events = requested(org, copy, "shop-db-copy").to_vec();
    events.push(leased(source, Duration::hours(1)));
    for (version, event) in events.iter().enumerate() {
        apply_volume(copy, version as i64 + 1, event, &mut conn).await?;
    }
    let found = one(&mut *conn, org, Key::Named("shop-db-copy"))
        .await?
        .expect("live");
    assert_eq!(
        (found.source_name.as_str(), found.stack_name.as_str()),
        ("shop-db-data", "rehearsal")
    );
    assert_eq!(
        one(&mut *conn, org, Key::Volume(copy)).await?,
        Some(found.clone())
    );
    assert_eq!(
        find(&mut *conn, org, Key::Stack("rehearsal")).await?.len(),
        1
    );
    assert!(due(&mut *conn, Utc::now()).await?.is_empty());
    assert_eq!(
        due(&mut *conn, Utc::now() + Duration::hours(2)).await?,
        vec![found]
    );
    let version: i64 =
        sqlx::query_scalar("SELECT stream_version FROM grund_volumes WHERE volume_id = $1")
            .bind(copy)
            .fetch_one(&mut *conn)
            .await?;
    assert_eq!(version, 3, "the lease moves the volume's projected version");
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn a_renewal_moves_the_expiry_and_deleting_the_copy_ends_the_lease(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (org, source, copy) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let mut conn = pool.acquire().await?;
    let mut events = requested(org, copy, "shop-db-copy").to_vec();
    events.push(leased(source, Duration::hours(1)));
    events.push(leased(source, Duration::hours(5)));
    for (version, event) in events.iter().enumerate() {
        apply_volume(copy, version as i64 + 1, event, &mut conn).await?;
    }
    let found = one(&mut *conn, org, Key::Named("shop-db-copy"))
        .await?
        .expect("live");
    assert!(found.expires_at > Utc::now() + Duration::hours(4));
    audit::record(
        &mut *conn,
        (Some(Uuid::from_u128(7)), "renew"),
        &found,
        found.expires_at,
    )
    .await?;
    audit::record(&mut *conn, (None, "expire"), &found, found.expires_at).await?;
    let entries = audit::entries(&mut *conn, org, 10).await?;
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.action.as_str(), e.actor))
            .collect::<Vec<_>>(),
        vec![("expire", None), ("renew", Some(Uuid::from_u128(7)))]
    );
    let deleted = VolumeEvent::DeleteRequested {
        machine_id: None,
        requested_at: Utc::now(),
        purge_after: Some(Utc::now()),
    };
    apply_volume(copy, 5, &deleted, &mut conn).await?;
    assert_eq!(
        one(&mut *conn, org, Key::Named("shop-db-copy")).await?,
        None
    );
    assert!(find(&mut *conn, org, Key::All).await?.is_empty());
    Ok(())
}
