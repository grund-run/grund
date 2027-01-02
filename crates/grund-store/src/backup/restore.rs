//! The ledger side of restoring a point into a new volume by name: the
//! newest verified point, whether a point is restorable without touching
//! its source's backups, the target machine, and the attempt itself.

use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// Why a point cannot be restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointRefusal {
    /// No such verified point of this volume.
    Missing,
    /// A prune of the point is due, running or done.
    Pruning,
}

/// One restore attempt to record.
#[derive(Debug, Clone)]
pub struct RestoreAttempt<'a> {
    pub organisation_id: Uuid,
    /// The source volume's consumer, whose credentials open the repository.
    pub app_id: Uuid,
    pub source_volume_id: Uuid,
    pub attempt_id: Uuid,
    pub machine_id: Uuid,
    /// The source's stream version the attempt is fenced to.
    pub placement_generation: i64,
    pub destination_volume_id: Uuid,
    pub snapshot_id: &'a str,
}

/// The newest verified point of `volume` that no prune has claimed.
pub async fn newest_point(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    volume: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT p.snapshot_id FROM grund_volume_backup_points p WHERE p.organisation_id=$1 AND p.volume_id=$2 AND NOT EXISTS (SELECT 1 FROM grund_volume_backup_attempts a WHERE a.organisation_id=p.organisation_id AND a.volume_id=p.volume_id AND a.snapshot_id=p.snapshot_id AND a.operation='prune' AND a.status IN ('pending','leased','completed')) ORDER BY p.completed_at DESC,p.snapshot_id DESC LIMIT 1")
        .bind(org)
        .bind(volume)
        .fetch_optional(executor)
        .await
}

/// Whether `snapshot` of `source` can be read by a restore. It locks the
/// point and changes nothing: a point with a prune due or running is
/// refused rather than withdrawn from its retention.
pub async fn check_point(
    conn: &mut PgConnection,
    (org, source): (Uuid, Uuid),
    snapshot: &str,
) -> Result<Result<(), PointRefusal>, sqlx::Error> {
    let present: Option<i32> = sqlx::query_scalar("SELECT 1 FROM grund_volume_backup_points WHERE organisation_id=$1 AND volume_id=$2 AND snapshot_id=$3 FOR SHARE")
        .bind(org).bind(source).bind(snapshot).fetch_optional(&mut *conn).await?;
    if present.is_none() {
        return Ok(Err(PointRefusal::Missing));
    }
    let pruning: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM grund_volume_backup_attempts WHERE organisation_id=$1 AND volume_id=$2 AND snapshot_id=$3 AND operation='prune' AND status IN ('pending','leased','completed'))")
        .bind(org).bind(source).bind(snapshot).fetch_one(&mut *conn).await?;
    Ok(if pruning {
        Err(PointRefusal::Pruning)
    } else {
        Ok(())
    })
}

/// Whether `machine` is one of `org`'s machines that can hold a restored
/// managed directory now.
pub async fn eligible_machine(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    machine: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM grund_machines m JOIN grund_machine_presence p ON p.machine_id = m.machine_id WHERE m.machine_id=$1 AND m.pool_organisation_id=$2 AND ((m.state='active' AND m.pool <> 'management' AND m.minted_by LIKE 'account:%') OR (m.pool='management' AND m.state='leased')) AND m.cordoned_at IS NULL AND p.capabilities->>'volumes' = 'true')")
        .bind(machine)
        .bind(org)
        .fetch_one(executor)
        .await
}

/// Records `a` as pending work for its machine.
pub async fn insert(
    executor: impl PgExecutor<'_>,
    a: &RestoreAttempt<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO grund_volume_backup_attempts (organisation_id,app_id,volume_id,attempt_id,machine_id,placement_generation,operation,source_volume_id,destination_volume_id,snapshot_id,status) VALUES ($1,$2,$3,$4,$5,$6,'restore',$3,$7,$8,'pending')")
        .bind(a.organisation_id).bind(a.app_id).bind(a.source_volume_id).bind(a.attempt_id).bind(a.machine_id).bind(a.placement_generation).bind(a.destination_volume_id).bind(a.snapshot_id)
        .execute(executor).await.map(drop)
}

/// Withdraws the restores into `destination` no machine has started, and
/// says whether one is still running.
pub async fn cancel_pending(
    conn: &mut PgConnection,
    org: Uuid,
    destination: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE grund_volume_backup_attempts SET status='failed',failure_class='source' WHERE organisation_id=$1 AND destination_volume_id=$2 AND operation='restore' AND status='pending'")
        .bind(org).bind(destination).execute(&mut *conn).await?;
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM grund_volume_backup_attempts WHERE organisation_id=$1 AND destination_volume_id=$2 AND operation='restore' AND status='leased' AND leased_until>clock_timestamp())")
        .bind(org).bind(destination).fetch_one(&mut *conn).await
}
