//! Apps, their releases and replicas (grund-docs design/apps.md §10.2): the
//! read model of the grund-app streams ([`apply_app`]), what machines report
//! about replicas, and sealed secret values.

use chrono::{DateTime, Utc};
use grund_domain::app::{AppEvent, DrainReason, PlaceReason};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, PgExecutor, types::Json};
use uuid::Uuid;

/// Applies one app event at `version`. Every event after `Created` first
/// claims its version on the app's row; one at or below it was applied
/// already and changes nothing.
pub async fn apply_app(
    app_id: Uuid,
    version: i64,
    event: &AppEvent,
    connection: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    if let AppEvent::Created {
        organisation_id,
        name,
        settings,
        created_by,
        created_at,
    } = event
    {
        sqlx::query(
            "INSERT INTO grund_apps (app_id, organisation_id, name, settings, created_by, created_at, stream_version) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (app_id) DO UPDATE SET organisation_id = EXCLUDED.organisation_id, \
               name = EXCLUDED.name, settings = EXCLUDED.settings, created_by = EXCLUDED.created_by, \
               created_at = EXCLUDED.created_at, stream_version = EXCLUDED.stream_version \
             WHERE grund_apps.stream_version < EXCLUDED.stream_version",
        )
        .bind(app_id)
        .bind(organisation_id)
        .bind(name.as_str())
        .bind(Json(settings))
        .bind(created_by)
        .bind(created_at)
        .bind(version)
        .execute(&mut *connection)
        .await?;
        activity(
            connection,
            app_id,
            version,
            *created_at,
            "created",
            json!({}),
        )
        .await?;
        return Ok(());
    }
    let claimed = sqlx::query(
        "UPDATE grund_apps SET stream_version = $2 WHERE app_id = $1 AND stream_version < $2",
    )
    .bind(app_id)
    .bind(version)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Ok(());
    }
    match event {
        AppEvent::Created { .. } | AppEvent::StackOwnershipAssigned { .. } => {}
        AppEvent::Configured {
            settings,
            configured_by,
            configured_at,
        } => {
            sqlx::query("UPDATE grund_apps SET settings = $2 WHERE app_id = $1")
                .bind(app_id)
                .bind(Json(settings))
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                *configured_at,
                "configured",
                json!({ "copies": settings.copies, "by": configured_by }),
            )
            .await?;
        }
        AppEvent::ReleaseCreated { release } => {
            sqlx::query(
                "INSERT INTO grund_releases (app_id, number, spec, image_digest, platforms, \
                   exposed_ports, secret_versions, source, rollback_of, note, created_by, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                 ON CONFLICT (app_id, number) DO NOTHING",
            )
            .bind(app_id)
            .bind(release.number as i32)
            .bind(Json(&release.spec))
            .bind(&release.image_digest)
            .bind(Json(&release.platforms))
            .bind(release.exposed_ports.as_ref().map(Json))
            .bind(Json(&release.secret_versions))
            .bind(release.source.as_str())
            .bind(release.rollback_of.map(|n| n as i32))
            .bind(&release.note)
            .bind(release.created_by)
            .bind(release.created_at)
            .execute(&mut *connection)
            .await?;
            if let Some(origin) = &release.external_release {
                let (organisation_id, app_name): (Uuid, String) = sqlx::query_as(
                    "SELECT organisation_id, name FROM grund_apps WHERE app_id = $1",
                )
                .bind(app_id)
                .fetch_one(&mut *connection)
                .await?;
                sqlx::query(
                    "INSERT INTO grund_app_external_owners \
                     (organisation_id, app_id, forest_organisation, destination, project, stream_version) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (organisation_id, app_id) DO UPDATE SET stream_version = EXCLUDED.stream_version \
                     WHERE grund_app_external_owners.forest_organisation = EXCLUDED.forest_organisation \
                       AND grund_app_external_owners.destination = EXCLUDED.destination \
                       AND grund_app_external_owners.project = EXCLUDED.project \
                       AND grund_app_external_owners.stream_version < EXCLUDED.stream_version",
                )
                .bind(organisation_id)
                .bind(app_id)
                .bind(&origin.forest_organisation)
                .bind(&origin.destination)
                .bind(&origin.project)
                .bind(version)
                .execute(&mut *connection)
                .await?;
                let inserted = sqlx::query(
                    "INSERT INTO grund_app_external_releases \
                     (organisation_id, forest_organisation, destination, intent_id, app_name, app_id, \
                      artifact_id, request_digest, release_number, stream_version) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                     ON CONFLICT (organisation_id, forest_organisation, destination, intent_id, app_name) DO NOTHING",
                )
                .bind(organisation_id)
                .bind(&origin.forest_organisation)
                .bind(&origin.destination)
                .bind(origin.intent_id)
                .bind(&app_name)
                .bind(app_id)
                .bind(origin.artifact_id)
                .bind(origin.request_digest.as_slice())
                .bind(release.number as i32)
                .bind(version)
                .execute(&mut *connection)
                .await?;
                if inserted.rows_affected() == 0 {
                    let existing: (Uuid, Uuid, Vec<u8>, i32) = sqlx::query_as(
                        "SELECT app_id, artifact_id, request_digest, release_number \
                         FROM grund_app_external_releases WHERE organisation_id = $1 \
                         AND forest_organisation = $2 AND destination = $3 \
                         AND intent_id = $4 AND app_name = $5",
                    )
                    .bind(organisation_id)
                    .bind(&origin.forest_organisation)
                    .bind(&origin.destination)
                    .bind(origin.intent_id)
                    .bind(&app_name)
                    .fetch_one(&mut *connection)
                    .await?;
                    if existing
                        != (
                            app_id,
                            origin.artifact_id,
                            origin.request_digest.to_vec(),
                            release.number as i32,
                        )
                    {
                        return Err(sqlx::Error::Protocol(
                            "external release key conflicts with its app event".into(),
                        ));
                    }
                }
            }
            sqlx::query("UPDATE grund_apps SET halted = false WHERE app_id = $1")
                .bind(app_id)
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                release.created_at,
                "release_created",
                json!({
                    "release": release.number,
                    "image": release.spec.image,
                    "source": release.source.as_str(),
                    "rollback_of": release.rollback_of,
                    "note": release.note,
                    "by": release.created_by,
                }),
            )
            .await?;
        }
        AppEvent::RolloutStarted {
            rollout_id,
            from,
            to,
            started_at,
            serial,
        } => {
            sqlx::query("UPDATE grund_apps SET rollout = $2 WHERE app_id = $1")
                .bind(app_id)
                .bind(json!({
                    "rollout_id": rollout_id,
                    "from": from,
                    "to": to,
                    "state": "in_progress",
                    "started_at": started_at,
                    "serial": serial,
                }))
                .execute(&mut *connection)
                .await?;
            set_outcome(connection, app_id, *to, "rolling_out", None, None).await?;
            activity(
                connection,
                app_id,
                version,
                *started_at,
                "rollout_started",
                json!({ "from": from, "to": to, "serial": serial }),
            )
            .await?;
        }
        AppEvent::ReplicaPlaced {
            replica_id,
            slot,
            release,
            machine_id,
            placement,
            reason,
            placed_at,
        } => {
            sqlx::query(
                "INSERT INTO grund_replicas (replica_id, app_id, organisation_id, machine_id, slot, \
                   release, placement, state, placed_at) \
                 SELECT $1, $2, a.organisation_id, $3, $4, $5, $6, 'running', $7 \
                 FROM grund_apps a WHERE a.app_id = $2 \
                 ON CONFLICT (replica_id) DO NOTHING",
            )
            .bind(replica_id)
            .bind(app_id)
            .bind(machine_id)
            .bind(*slot as i32)
            .bind(*release as i32)
            .bind(*placement as i64)
            .bind(placed_at)
            .execute(&mut *connection)
            .await?;
            activity(
                connection,
                app_id,
                version,
                *placed_at,
                "replica_placed",
                json!({
                    "replica_id": replica_id,
                    "slot": slot,
                    "release": release,
                    "machine_id": machine_id,
                    "reason": place_reason(*reason),
                }),
            )
            .await?;
        }
        AppEvent::ReplicaDraining {
            replica_id,
            reason,
            draining_at,
        } => {
            sqlx::query(
                "UPDATE grund_replicas SET state = 'draining', draining_since = $2 WHERE replica_id = $1",
            )
            .bind(replica_id)
            .bind(draining_at)
            .execute(&mut *connection)
            .await?;
            let replica = replica_brief(connection, *replica_id).await?;
            activity(
                connection,
                app_id,
                version,
                *draining_at,
                "replica_draining",
                json!({
                    "replica_id": replica_id,
                    "reason": drain_reason(*reason),
                    "replica": replica,
                }),
            )
            .await?;
        }
        AppEvent::ReplicaRemoved {
            replica_id,
            removed_at,
        } => {
            let replica = replica_brief(connection, *replica_id).await?;
            sqlx::query("DELETE FROM grund_replicas WHERE replica_id = $1")
                .bind(replica_id)
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                *removed_at,
                "replica_removed",
                json!({ "replica_id": replica_id, "replica": replica }),
            )
            .await?;
        }
        AppEvent::ReplicaLost {
            replica_id,
            machine_id,
            lost_at,
        } => {
            let replica = replica_brief(connection, *replica_id).await?;
            sqlx::query("DELETE FROM grund_replicas WHERE replica_id = $1")
                .bind(replica_id)
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                *lost_at,
                "replica_lost",
                json!({ "replica_id": replica_id, "machine_id": machine_id, "replica": replica }),
            )
            .await?;
            let disconnected: Option<(Uuid, String, String, DateTime<Utc>)> = sqlx::query_as(
                "SELECT a.organisation_id, COALESCE(m.pool_name, m.name), o.slug, \
                        COALESCE(p.last_seen_at, m.registered_at) \
                 FROM grund_apps a JOIN grund_machines m ON m.machine_id = $2 \
                 JOIN grund_organisations o ON o.organisation_id = a.organisation_id \
                 LEFT JOIN grund_machine_presence p ON p.machine_id = m.machine_id \
                 WHERE a.app_id = $1 AND m.pool_organisation_id = a.organisation_id \
                   AND m.state <> 'revoked' \
                   AND (p.last_seen_at IS NULL OR p.last_seen_at <= $3 - interval '30 seconds')",
            )
            .bind(app_id)
            .bind(machine_id)
            .bind(lost_at)
            .fetch_optional(&mut *connection)
            .await?;
            if let Some((organisation_id, machine_name, slug, last_seen)) = disconnected {
                let mut episode = [0; 24];
                episode[..16].copy_from_slice(organisation_id.as_bytes());
                episode[16..].copy_from_slice(&last_seen.timestamp_micros().to_be_bytes());
                crate::notifications::emit_org(
                    connection,
                    organisation_id,
                    "machine.disconnected",
                    Uuid::new_v5(machine_id, &episode),
                    &machine_name,
                    &format!("/{slug}/machines"),
                    *lost_at,
                )
                .await?;
            }
        }
        AppEvent::RolloutSucceeded {
            rollout_id,
            succeeded_at,
        } => {
            let to = end_rollout(
                connection,
                app_id,
                *rollout_id,
                "succeeded",
                None,
                *succeeded_at,
            )
            .await?;
            activity(
                connection,
                app_id,
                version,
                *succeeded_at,
                "rollout_succeeded",
                json!({ "release": to }),
            )
            .await?;
        }
        AppEvent::RolloutFailed {
            rollout_id,
            reason,
            rolled_back,
            failed_at,
        } => {
            let to = end_rollout(
                connection,
                app_id,
                *rollout_id,
                "failed",
                Some(reason),
                *failed_at,
            )
            .await?;
            if let Some(to) = to {
                set_outcome(
                    connection,
                    app_id,
                    to,
                    "failed",
                    Some(reason),
                    Some(*failed_at),
                )
                .await?;
            }
            sqlx::query("UPDATE grund_apps SET halted = $2 WHERE app_id = $1")
                .bind(app_id)
                .bind(!rolled_back)
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                *failed_at,
                "rollout_failed",
                json!({ "release": to, "reason": reason, "rolled_back": rolled_back }),
            )
            .await?;
            let (organisation_id, app_name, slug): (Uuid, String, String) = sqlx::query_as(
                "SELECT a.organisation_id, a.name, o.slug FROM grund_apps a \
                 JOIN grund_organisations o ON o.organisation_id = a.organisation_id \
                 WHERE a.app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&mut *connection)
            .await?;
            crate::notifications::emit_org(
                connection,
                organisation_id,
                if *rolled_back {
                    "release.rolled_back"
                } else {
                    "release.failed"
                },
                *rollout_id,
                &app_name,
                &format!("/{slug}/apps/{app_name}/deployments"),
                *failed_at,
            )
            .await?;
        }
        AppEvent::RolloutSuperseded {
            rollout_id,
            by,
            superseded_at,
        } => {
            let to = end_rollout(
                connection,
                app_id,
                *rollout_id,
                "superseded",
                None,
                *superseded_at,
            )
            .await?;
            if let Some(to) = to {
                set_outcome(
                    connection,
                    app_id,
                    to,
                    "superseded",
                    None,
                    Some(*superseded_at),
                )
                .await?;
            }
            activity(
                connection,
                app_id,
                version,
                *superseded_at,
                "rollout_superseded",
                json!({ "release": to, "by": by }),
            )
            .await?;
        }
        AppEvent::CurrentReleaseSet { release, set_at } => {
            sqlx::query(
                "UPDATE grund_releases SET outcome = 'replaced' \
                 WHERE app_id = $1 AND outcome = 'live' AND number <> $2",
            )
            .bind(app_id)
            .bind(*release as i32)
            .execute(&mut *connection)
            .await?;
            set_outcome(connection, app_id, *release, "live", None, Some(*set_at)).await?;
            sqlx::query("UPDATE grund_apps SET current_release = $2 WHERE app_id = $1")
                .bind(app_id)
                .bind(*release as i32)
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                *set_at,
                "current_release_set",
                json!({ "release": release }),
            )
            .await?;
        }
        AppEvent::CurrentReleaseResumed {
            release,
            resumed_at,
        } => {
            sqlx::query("UPDATE grund_apps SET halted = false, rollout = NULL WHERE app_id = $1")
                .bind(app_id)
                .execute(&mut *connection)
                .await?;
            activity(
                connection,
                app_id,
                version,
                *resumed_at,
                "current_release_resumed",
                json!({ "release": release }),
            )
            .await?;
        }
        AppEvent::Deleted {
            deleted_by,
            deleted_at,
            purge_after,
        } => {
            sqlx::query(
                "UPDATE grund_apps SET deleted_at = $2, purge_after = $3 WHERE app_id = $1",
            )
            .bind(app_id)
            .bind(deleted_at)
            .bind(purge_after)
            .execute(&mut *connection)
            .await?;
            activity(
                connection,
                app_id,
                version,
                *deleted_at,
                "deleted",
                json!({ "by": deleted_by }),
            )
            .await?;
        }
        AppEvent::Restored {
            restored_by,
            restored_at,
        } => {
            sqlx::query("UPDATE grund_apps SET deleted_at = NULL, purge_after = NULL, halted = false WHERE app_id = $1")
                .bind(app_id).execute(&mut *connection).await?;
            activity(
                connection,
                app_id,
                version,
                *restored_at,
                "restored",
                json!({ "by": restored_by }),
            )
            .await?;
        }
        AppEvent::HostedVolumeLost {
            volume_id,
            name,
            host_name,
            lost_at,
            snapshot_id,
        } => {
            sqlx::query("UPDATE grund_apps SET lost_volumes = lost_volumes || jsonb_build_array(jsonb_build_object('volume_id',$2::text,'name',$3::text,'host_name',$4::text,'lost_at',$5::timestamptz,'snapshot_id',$6::text)) WHERE app_id=$1")
                .bind(app_id).bind(volume_id.to_string()).bind(name).bind(host_name).bind(lost_at).bind(snapshot_id)
                .execute(&mut *connection).await?;
        }
        AppEvent::HostedVolumeEmptyAccepted { volume_id, .. } => {
            sqlx::query("UPDATE grund_apps SET lost_volumes = (SELECT coalesce(jsonb_agg(CASE WHEN loss->>'volume_id'=$2::text THEN loss || jsonb_build_object('empty_replacement_accepted',true) ELSE loss END ORDER BY position), '[]'::jsonb) FROM jsonb_array_elements(lost_volumes) WITH ORDINALITY entries(loss,position)) WHERE app_id=$1")
                .bind(app_id).bind(volume_id.to_string()).execute(&mut *connection).await?;
        }
        AppEvent::Purged { purged_at } => {
            sqlx::query("UPDATE grund_apps SET purge_after = NULL WHERE app_id = $1")
                .bind(app_id)
                .execute(&mut *connection)
                .await?;
            activity(connection, app_id, version, *purged_at, "purged", json!({})).await?;
        }
    }
    Ok(())
}

fn place_reason(reason: PlaceReason) -> &'static str {
    match reason {
        PlaceReason::Scale => "scale",
        PlaceReason::Rollout => "rollout",
        PlaceReason::ReplaceLost => "replace_lost",
        PlaceReason::Spread => "spread",
        PlaceReason::Move => "move",
    }
}

fn drain_reason(reason: DrainReason) -> &'static str {
    match reason {
        DrainReason::Replaced => "replaced",
        DrainReason::NoRoom => "no_room",
        DrainReason::ScaledDown => "scaled_down",
        DrainReason::NoRelease => "no_release",
        DrainReason::LeaseEnded => "lease_ended",
        DrainReason::Deleted => "deleted",
    }
}

async fn replica_brief(
    connection: &mut PgConnection,
    replica_id: Uuid,
) -> Result<Value, sqlx::Error> {
    let row: Option<(i32, i32, Uuid)> = sqlx::query_as(
        "SELECT slot, release, machine_id FROM grund_replicas WHERE replica_id = $1",
    )
    .bind(replica_id)
    .fetch_optional(&mut *connection)
    .await?;
    Ok(row.map_or(Value::Null, |(slot, release, machine_id)| {
        json!({ "slot": slot, "release": release, "machine_id": machine_id })
    }))
}

async fn activity(
    connection: &mut PgConnection,
    app_id: Uuid,
    version: i64,
    at: DateTime<Utc>,
    kind: &str,
    detail: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_app_activity (app_id, version, at, kind, detail) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (app_id, version) DO NOTHING",
    )
    .bind(app_id)
    .bind(version)
    .bind(at)
    .bind(kind)
    .bind(detail)
    .execute(connection)
    .await?;
    Ok(())
}

async fn set_outcome(
    connection: &mut PgConnection,
    app_id: Uuid,
    number: u32,
    outcome: &str,
    reason: Option<&str>,
    ended_at: Option<DateTime<Utc>>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_releases SET outcome = $3, reason = $4, ended_at = $5 \
         WHERE app_id = $1 AND number = $2",
    )
    .bind(app_id)
    .bind(number as i32)
    .bind(outcome)
    .bind(reason.map(|r| r.chars().take(1000).collect::<String>()))
    .bind(ended_at)
    .execute(connection)
    .await?;
    Ok(())
}

async fn end_rollout(
    connection: &mut PgConnection,
    app_id: Uuid,
    rollout_id: Uuid,
    state: &str,
    reason: Option<&str>,
    at: DateTime<Utc>,
) -> Result<Option<u32>, sqlx::Error> {
    let to: Option<Option<i64>> = sqlx::query_scalar(
        "UPDATE grund_apps SET rollout = rollout || jsonb_build_object('state', $3::text, \
           'reason', $4::text, 'ended_at', $5::timestamptz) \
         WHERE app_id = $1 AND rollout->>'rollout_id' = $2::text \
         RETURNING (rollout->>'to')::bigint",
    )
    .bind(app_id)
    .bind(rollout_id.to_string())
    .bind(state)
    .bind(reason)
    .bind(at)
    .fetch_optional(connection)
    .await?;
    Ok(to.flatten().map(|n| n as u32))
}

/// An app as stored.
#[derive(Debug, Clone, FromRow)]
pub struct AppRow {
    pub app_id: Uuid,
    pub organisation_id: Uuid,
    pub name: String,
    pub settings: Json<grund_config::app::spec::AppSettings>,
    pub current_release: Option<i32>,
    pub rollout: Option<Value>,
    pub halted: bool,
    pub stream_version: i64,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub purge_after: Option<DateTime<Utc>>,
    pub waiting: Value,
    pub lost_volumes: Json<Vec<grund_domain::app::HostedVolumeLoss>>,
}

macro_rules! select_apps {
    ($tail:literal) => {
        concat!(
            "SELECT app_id, organisation_id, name, settings, current_release, rollout, halted, \
               stream_version, created_at, deleted_at, purge_after, waiting, lost_volumes FROM grund_apps ",
            $tail
        )
    };
}

/// A live app of the organisation, by name.
#[tracing::instrument(name = "store.apps.app_by_name", skip_all)]
pub async fn app_by_name(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<AppRow>, sqlx::Error> {
    sqlx::query_as(select_apps!(
        "WHERE organisation_id = $1 AND name = $2 AND deleted_at IS NULL"
    ))
    .bind(organisation_id)
    .bind(name)
    .fetch_optional(executor)
    .await
}

/// A deleted app remains name-addressable only during its recovery window.
pub async fn app_by_name_including_deleted(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<AppRow>, sqlx::Error> {
    sqlx::query_as(select_apps!(
        "WHERE organisation_id = $1 AND name = $2 AND (deleted_at IS NULL OR purge_after > clock_timestamp())"
    ))
    .bind(organisation_id).bind(name).fetch_optional(executor).await
}
/// Keep a deleted app addressable during its recovery window and for explicit
/// volume purge while it still has pending volumes beyond that deadline.
pub async fn app_by_name_for_volume_purge(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<AppRow>, sqlx::Error> {
    sqlx::query_as(select_apps!(
        "WHERE organisation_id = $1 AND name = $2 AND (deleted_at IS NULL OR purge_after > clock_timestamp() OR EXISTS (SELECT 1 FROM grund_volumes v WHERE v.organisation_id = $1 AND v.app_id = grund_apps.app_id AND v.status = 'pending_deletion'))"
    ))
    .bind(organisation_id).bind(name).fetch_optional(executor).await
}

/// Deleted apps offered only to an owner, never in ordinary app lists.
pub async fn restorable_apps(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<AppRow>, sqlx::Error> {
    sqlx::query_as(select_apps!(
        "WHERE organisation_id = $1 AND deleted_at IS NOT NULL AND purge_after > clock_timestamp() ORDER BY name LIMIT 500"
    ))
    .bind(organisation_id).fetch_all(executor).await
}

#[tracing::instrument(name = "store.apps.app", skip_all)]
pub async fn app(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
) -> Result<Option<AppRow>, sqlx::Error> {
    sqlx::query_as(select_apps!("WHERE app_id = $1"))
        .bind(app_id)
        .fetch_optional(executor)
        .await
}

/// The organisation's live apps, by name.
#[tracing::instrument(name = "store.apps.organisation_apps", skip_all)]
pub async fn organisation_apps(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<AppRow>, sqlx::Error> {
    sqlx::query_as(select_apps!(
        "WHERE organisation_id = $1 AND deleted_at IS NULL ORDER BY name LIMIT 500"
    ))
    .bind(organisation_id)
    .fetch_all(executor)
    .await
}

pub async fn count_live_apps(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM grund_apps WHERE organisation_id = $1 AND deleted_at IS NULL",
    )
    .bind(organisation_id)
    .fetch_one(executor)
    .await
}

/// Apps the reconciler should look at: live ones, and deleted ones that
/// still have replicas.
pub async fn apps_to_reconcile(
    executor: impl PgExecutor<'_>,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.app_id, a.organisation_id FROM grund_apps a \
         WHERE a.deleted_at IS NULL OR EXISTS (SELECT 1 FROM grund_replicas r WHERE r.app_id = a.app_id) \
         ORDER BY a.organisation_id, a.app_id",
    )
    .fetch_all(executor)
    .await
}

/// Records the slots the reconciler could not place, and when it looked.
pub async fn set_waiting(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    waiting: &Value,
    at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_apps SET waiting = $2, reconciled_at = $3 \
         WHERE app_id = $1 AND (waiting IS DISTINCT FROM $2 OR reconciled_at IS NULL \
           OR reconciled_at < $3 - interval '10 seconds')",
    )
    .bind(app_id)
    .bind(waiting)
    .bind(at)
    .execute(executor)
    .await?;
    Ok(())
}

/// A release as stored.
#[derive(Debug, Clone, FromRow)]
pub struct ReleaseRow {
    pub app_id: Uuid,
    pub number: i32,
    pub spec: Json<grund_config::app::spec::AppSpec>,
    pub image_digest: String,
    pub platforms: Json<Vec<String>>,
    pub exposed_ports: Option<Json<Vec<u16>>>,
    pub secret_versions: Json<Vec<grund_domain::app::SecretVersion>>,
    pub source: String,
    pub rollback_of: Option<i32>,
    pub note: String,
    pub created_by: Uuid,
    pub created_by_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub outcome: Option<String>,
    pub reason: Option<String>,
    pub ended_at: Option<DateTime<Utc>>,
}

/// The app's releases, newest first.
#[tracing::instrument(name = "store.apps.releases", skip_all)]
pub async fn releases(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    limit: i64,
) -> Result<Vec<ReleaseRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.app_id, r.number, r.spec, r.image_digest, r.platforms, r.exposed_ports, \
           r.secret_versions, r.source, r.rollback_of, r.note, r.created_by, \
           a.username AS created_by_name, r.created_at, r.outcome, r.reason, r.ended_at \
         FROM grund_releases r LEFT JOIN grund_accounts a ON a.account_id = r.created_by \
         WHERE r.app_id = $1 ORDER BY r.number DESC LIMIT $2",
    )
    .bind(app_id)
    .bind(limit)
    .fetch_all(executor)
    .await
}
/// One numbered release, including an older external release no longer in
/// the normal 100-item history window.
pub async fn release(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    number: i32,
) -> Result<Option<ReleaseRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.app_id, r.number, r.spec, r.image_digest, r.platforms, r.exposed_ports, \
           r.secret_versions, r.source, r.rollback_of, r.note, r.created_by, \
           a.username AS created_by_name, r.created_at, r.outcome, r.reason, r.ended_at \
         FROM grund_releases r LEFT JOIN grund_accounts a ON a.account_id = r.created_by \
         WHERE r.app_id = $1 AND r.number = $2",
    )
    .bind(app_id)
    .bind(number)
    .fetch_optional(executor)
    .await
}

/// Caches ports for a legacy release only if its image digest still matches.
#[tracing::instrument(name = "store.apps.cache_release_ports", skip_all)]
pub async fn cache_release_ports(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    number: i32,
    digest: &str,
    ports: &[u16],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_releases SET exposed_ports = $4 \
         WHERE app_id = $1 AND number = $2 AND image_digest = $3 AND exposed_ports IS NULL",
    )
    .bind(app_id)
    .bind(number)
    .bind(digest)
    .bind(Json(ports))
    .execute(executor)
    .await?;
    Ok(())
}

/// Cached checks of the currently running release, never a registry read.
pub async fn update_checks(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<(Uuid, Json<grund_domain::app::updates::ImageUpdate>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.app_id, c.observation FROM grund_app_update_checks c \
         JOIN grund_apps a ON a.app_id = c.app_id AND a.organisation_id = c.organisation_id \
         JOIN grund_releases r ON r.app_id = a.app_id AND r.number = a.current_release \
         WHERE c.organisation_id = $1 AND a.deleted_at IS NULL \
           AND c.base_release = a.current_release AND c.base_digest = r.image_digest",
    )
    .bind(organisation_id)
    .fetch_all(executor)
    .await
}

/// One tenant's cached observation, hidden if the running base changed.
pub async fn update_check(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    app_id: Uuid,
) -> Result<Option<Json<grund_domain::app::updates::ImageUpdate>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT c.observation FROM grund_app_update_checks c \
         JOIN grund_apps a ON a.app_id = c.app_id AND a.organisation_id = c.organisation_id \
         JOIN grund_releases r ON r.app_id = a.app_id AND r.number = a.current_release \
         WHERE c.organisation_id = $1 AND c.app_id = $2 AND a.deleted_at IS NULL \
           AND c.base_release = a.current_release AND c.base_digest = r.image_digest",
    )
    .bind(organisation_id)
    .bind(app_id)
    .fetch_optional(executor)
    .await
}

/// Save a completed explicit check only while its base release still runs.
pub async fn save_update_check(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    app_id: Uuid,
    update: &grund_domain::app::updates::ImageUpdate,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "INSERT INTO grund_app_update_checks \
         (organisation_id, app_id, base_release, base_digest, checked_at, observation) \
         SELECT $1, $2, $3, $4, $5, $6 FROM grund_apps a \
         JOIN grund_releases r ON r.app_id = a.app_id AND r.number = a.current_release \
         WHERE a.organisation_id = $1 AND a.app_id = $2 AND a.deleted_at IS NULL \
           AND a.current_release = $3 AND r.image_digest = $4 \
         ON CONFLICT (organisation_id, app_id) DO UPDATE SET \
           base_release = EXCLUDED.base_release, base_digest = EXCLUDED.base_digest, \
           checked_at = EXCLUDED.checked_at, observation = EXCLUDED.observation \
         WHERE grund_app_update_checks.checked_at <= EXCLUDED.checked_at",
    )
    .bind(organisation_id)
    .bind(app_id)
    .bind(update.base_release as i32)
    .bind(&update.current_digest)
    .bind(update.checked_at)
    .bind(Json(update))
    .execute(executor)
    .await?
    .rows_affected()
        == 1)
}

/// The release an app runs, for its organisation's list.
#[derive(Debug, Clone, FromRow)]
pub struct RunningRow {
    pub app_id: Uuid,
    pub number: i32,
    pub spec: Json<grund_config::app::spec::AppSpec>,
    pub created_at: DateTime<Utc>,
}

/// For each live app of the organisation that has a release, its current
/// release, or its newest while none has gone live. One row per app.
#[tracing::instrument(name = "store.apps.running_releases", skip_all)]
pub async fn running_releases(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<RunningRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT ON (r.app_id) r.app_id, r.number, r.spec, r.created_at \
         FROM grund_releases r JOIN grund_apps a ON a.app_id = r.app_id \
         WHERE a.organisation_id = $1 AND a.deleted_at IS NULL \
         ORDER BY r.app_id, (r.number = a.current_release) IS TRUE DESC, r.number DESC",
    )
    .bind(organisation_id)
    .fetch_all(executor)
    .await
}

/// A replica with what its machine last said about it.
#[derive(Debug, Clone, FromRow)]
pub struct ReplicaRow {
    pub replica_id: Uuid,
    pub app_id: Uuid,
    pub machine_id: Uuid,
    pub machine_name: Option<String>,
    pub machine_pool: Option<String>,
    pub slot: i32,
    pub release: i32,
    pub state: String,
    pub placed_at: DateTime<Utc>,
    pub observed_state: Option<String>,
    pub ready: Option<bool>,
    pub ready_since: Option<DateTime<Utc>>,
    pub restarts: Option<i32>,
    pub last_exit_code: Option<i32>,
    pub reason: Option<String>,
    pub observed_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// The app's replicas, by slot, newest placement first within a slot.
#[tracing::instrument(name = "store.apps.app_replicas", skip_all)]
pub async fn app_replicas(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
) -> Result<Vec<ReplicaRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.replica_id, r.app_id, r.machine_id, m.pool_name AS machine_name, m.pool AS machine_pool, \
           r.slot, r.release, r.state, r.placed_at, s.state AS observed_state, s.ready, s.ready_since, s.restarts, \
           s.last_exit_code, s.reason, s.observed_at, p.last_seen_at \
         FROM grund_replicas r \
         LEFT JOIN grund_replica_status s ON s.replica_id = r.replica_id AND s.machine_id = r.machine_id \
         LEFT JOIN grund_machines m ON m.machine_id = r.machine_id \
         LEFT JOIN grund_machine_presence p ON p.machine_id = r.machine_id \
         WHERE r.app_id = $1 ORDER BY r.slot, r.placement DESC",
    )
    .bind(app_id)
    .fetch_all(executor)
    .await
}

/// What the reconciler needs about each replica of an app.
#[derive(Debug, Clone, FromRow)]
pub struct StatusRow {
    pub replica_id: Uuid,
    pub state: String,
    pub ready: bool,
    pub ready_since: Option<DateTime<Utc>>,
    pub ever_ready: bool,
    pub restarts: i32,
    pub last_exit_code: i32,
    pub reason: String,
    pub idle: bool,
}

/// The reports for the app's replicas, from the machine each is placed on.
pub async fn app_statuses(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
) -> Result<Vec<StatusRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.replica_id, s.state, s.ready, s.ready_since, s.ever_ready, s.restarts, \
           s.last_exit_code, s.reason, s.idle \
         FROM grund_replica_status s JOIN grund_replicas r \
           ON r.replica_id = s.replica_id AND r.machine_id = s.machine_id \
         WHERE r.app_id = $1",
    )
    .bind(app_id)
    .fetch_all(executor)
    .await
}

/// One replica as a machine reports it.
#[derive(Debug, Clone)]
pub struct Report<'a> {
    pub replica_id: Uuid,
    pub state: &'a str,
    pub ready: bool,
    /// When it became ready, as the instance reckons it from the agent's
    /// "ready for".
    pub ready_since: Option<DateTime<Utc>>,
    pub restarts: i32,
    pub last_exit_code: i32,
    pub reason: &'a str,
    /// Draining with nothing in flight through the gate.
    pub idle: bool,
}

/// Records what a machine reports about its replicas, only for replicas
/// placed on it, and says whether anything the reconciler decides on
/// (state, readiness, restarts) changed. A replica's `ready_since` stays as
/// first recorded while it stays ready, so a reported duration's jitter does
/// not move it.
pub async fn record_reports(
    connection: &mut PgConnection,
    machine_id: Uuid,
    reports: &[Report<'_>],
    at: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let mut changed = false;
    for report in reports {
        let before: Option<(String, bool, i32, bool)> = sqlx::query_as(
            "SELECT state, ready, restarts, idle FROM grund_replica_status WHERE replica_id = $1",
        )
        .bind(report.replica_id)
        .fetch_optional(&mut *connection)
        .await?;
        let written = sqlx::query(
            "INSERT INTO grund_replica_status (replica_id, machine_id, state, ready, ready_since, \
               ever_ready, restarts, last_exit_code, reason, observed_at, idle) \
             SELECT $1, $2, $3, $4, $5, $4, $6, $7, $8, $9, $10 \
             FROM grund_replicas r WHERE r.replica_id = $1 AND r.machine_id = $2 \
             ON CONFLICT (replica_id) DO UPDATE SET \
               state = EXCLUDED.state, ready = EXCLUDED.ready, \
               ready_since = CASE WHEN EXCLUDED.ready AND grund_replica_status.ready \
                                  THEN grund_replica_status.ready_since \
                                  WHEN EXCLUDED.ready THEN EXCLUDED.ready_since ELSE NULL END, \
               ever_ready = grund_replica_status.ever_ready OR EXCLUDED.ready, \
               restarts = EXCLUDED.restarts, last_exit_code = EXCLUDED.last_exit_code, \
               reason = EXCLUDED.reason, observed_at = EXCLUDED.observed_at, idle = EXCLUDED.idle \
             WHERE grund_replica_status.machine_id = EXCLUDED.machine_id",
        )
        .bind(report.replica_id)
        .bind(machine_id)
        .bind(report.state)
        .bind(report.ready)
        .bind(report.ready_since)
        .bind(report.restarts)
        .bind(report.last_exit_code)
        .bind(report.reason.chars().take(500).collect::<String>())
        .bind(at)
        .bind(report.idle)
        .execute(&mut *connection)
        .await?
        .rows_affected();
        let now = (
            report.state.to_string(),
            report.ready,
            report.restarts,
            report.idle,
        );
        if written > 0 && before.as_ref() != Some(&now) {
            changed = true;
        }
    }
    Ok(changed)
}

/// Accepts a terminal stop receipt only for this tenant's current placement and
/// operation, after its first signed drain document, never a future generation.
pub async fn record_stack_receipt(
    connection: &mut PgConnection,
    organisation_id: Uuid,
    machine_id: Uuid,
    replica_id: Uuid,
    generation: i64,
    operation_id: Uuid,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "INSERT INTO grund_stack_receipts(organisation_id,stack_id,operation_id,replica_id,machine_id,generation) \
         SELECT member.organisation_id,member.stack_id,$5,r.replica_id,r.machine_id,$4 \
         FROM grund_stack_members member \
         JOIN grund_replicas r ON r.app_id=member.app_id AND r.organisation_id=member.organisation_id \
         JOIN grund_machines machine ON machine.machine_id=r.machine_id AND machine.pool_organisation_id=member.organisation_id AND machine.state <> 'revoked' \
         JOIN grund_machine_documents document ON document.machine_id=r.machine_id \
         WHERE member.organisation_id=$1 AND r.machine_id=$2 AND r.replica_id=$3 \
           AND r.state='draining' AND member.operation_id=$5 AND member.required_generation>0 \
           AND $4>=member.required_generation AND $4<=document.generation \
         ON CONFLICT(organisation_id,stack_id,operation_id,replica_id) DO UPDATE \
           SET generation=EXCLUDED.generation,received_at=clock_timestamp() \
           WHERE grund_stack_receipts.machine_id=EXCLUDED.machine_id \
             AND grund_stack_receipts.generation<EXCLUDED.generation",
    ).bind(organisation_id).bind(machine_id).bind(replica_id).bind(generation).bind(operation_id)
        .execute(connection).await?.rows_affected()>0)
}

/// The status rows of one machine's replicas, to tell what a report
/// changed.
pub async fn machine_statuses(
    executor: impl PgExecutor<'_>,
    machine_id: Uuid,
) -> Result<Vec<StatusRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT replica_id, state, ready, ready_since, ever_ready, restarts, last_exit_code, reason \
         FROM grund_replica_status WHERE machine_id = $1",
    )
    .bind(machine_id)
    .fetch_all(executor)
    .await
}

/// Forgets reports about replicas that are gone, after an hour.
pub async fn sweep_statuses(executor: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM grund_replica_status s WHERE observed_at < clock_timestamp() - interval '1 hour' \
         AND NOT EXISTS (SELECT 1 FROM grund_replicas r WHERE r.replica_id = s.replica_id)",
    )
    .execute(executor)
    .await?
    .rows_affected())
}

/// A replica a machine should run, with its release, for its document.
#[derive(Debug, Clone, FromRow)]
pub struct PlacedRow {
    pub replica_id: Uuid,
    pub app_id: Uuid,
    pub app_name: String,
    pub slot: i32,
    pub release: i32,
    pub placement: i64,
    pub state: String,
    pub spec: Json<grund_config::app::spec::AppSpec>,
    pub image_digest: String,
    pub secret_versions: Json<Vec<grund_domain::app::SecretVersion>>,
}

/// The replicas placed on a machine, in a stable order.
pub async fn machine_replicas(
    executor: impl PgExecutor<'_>,
    machine_id: Uuid,
) -> Result<Vec<PlacedRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.replica_id, r.app_id, a.name AS app_name, r.slot, r.release, r.placement, r.state, \
           rel.spec, rel.image_digest, rel.secret_versions \
         FROM grund_replicas r \
         JOIN grund_apps a ON a.app_id = r.app_id \
         JOIN grund_releases rel ON rel.app_id = r.app_id AND rel.number = r.release \
         WHERE r.machine_id = $1 AND a.deleted_at IS NULL ORDER BY r.replica_id",
    )
    .bind(machine_id)
    .fetch_all(executor)
    .await
}

/// A running replica of an organisation's app, as its network's list names
/// it: where it is, what its app accepts, and whether its machine last said
/// it is ready.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EndpointRow {
    pub replica_id: Uuid,
    pub machine_id: Uuid,
    pub app_name: String,
    pub stack_alias: Option<String>,
    pub spec: Json<grund_config::app::spec::AppSpec>,
    pub ready: bool,
}

/// The running (not draining) replicas of `organisation_id`'s live apps, in
/// a stable order, for its private network's list.
pub async fn organisation_endpoints(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<EndpointRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.replica_id, r.machine_id, a.name AS app_name, rel.spec, \
           COALESCE(s.ready, false) AS ready, \
           CASE WHEN stack.status <> 'deleted' THEN member.service || '.' || stack.name END AS stack_alias \
         FROM grund_replicas r \
         JOIN grund_apps a ON a.app_id = r.app_id AND a.deleted_at IS NULL \
         JOIN grund_releases rel ON rel.app_id = r.app_id AND rel.number = r.release \
         LEFT JOIN grund_replica_status s ON s.replica_id = r.replica_id AND s.machine_id = r.machine_id \
         LEFT JOIN grund_stack_members member ON member.organisation_id=r.organisation_id AND member.app_id=r.app_id \
         LEFT JOIN grund_stacks stack ON stack.organisation_id=member.organisation_id AND stack.stack_id=member.stack_id \
         WHERE r.organisation_id = $1 AND r.state = 'running' \
         ORDER BY r.machine_id, r.replica_id",
    )
    .bind(organisation_id)
    .fetch_all(executor)
    .await
}

/// The machines the replicas of `app_id` are on, to rebuild their
/// documents.
pub async fn app_machines(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT machine_id FROM grund_replicas WHERE app_id = $1")
        .bind(app_id)
        .fetch_all(executor)
        .await
}

/// Returning management machines with replicas of this app. A true receipt
/// means every nondeleted hosted volume on the machine has a cleared slot
/// after its physical detach acknowledgement.
pub async fn ended_lease_machines(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    app_id: Uuid,
) -> Result<Vec<(Uuid, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT r.machine_id, NOT EXISTS ( \
           SELECT 1 FROM grund_volumes v \
           WHERE v.organisation_id=$1 AND v.machine_id=r.machine_id \
             AND v.status <> 'deleted' AND (v.slot IS NOT NULL OR v.detachment_pending) \
         ) AS detached \
         FROM grund_replicas r JOIN grund_machines m ON m.machine_id=r.machine_id \
         WHERE r.organisation_id=$1 AND r.app_id=$2 AND m.pool='management' \
           AND ((m.state='returning' AND m.returning_organisation_id=$1) \
               OR EXISTS (SELECT 1 FROM grund_volumes lost WHERE lost.organisation_id=$1 \
                   AND lost.app_id=$2 AND lost.machine_id=r.machine_id \
                   AND lost.lost_host_id IS NOT NULL)) \
         ORDER BY r.machine_id",
    )
    .bind(organisation_id)
    .bind(app_id)
    .fetch_all(executor)
    .await
}

/// Other apps, durable stack reservations and whole VMs held per machine.
pub async fn reservations(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    except_app: Uuid,
) -> Result<Vec<Reservation>, sqlx::Error> {
    resource_reservations(executor, organisation_id, except_app, None).await
}

/// Shared machine occupancy excluding the stack whose full transition is being admitted.
pub async fn reservations_for_stack(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    except_stack: Option<Uuid>,
) -> Result<Vec<Reservation>, sqlx::Error> {
    resource_reservations(executor, organisation_id, Uuid::nil(), except_stack).await
}

async fn resource_reservations(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    except_app: Uuid,
    except_stack: Option<Uuid>,
) -> Result<Vec<Reservation>, sqlx::Error> {
    sqlx::query_as(
        "WITH own_stack AS (SELECT stack_id FROM grund_stack_members WHERE organisation_id=$1 AND app_id=$2), \
         actual AS ( \
           SELECT r.machine_id, member.stack_id, \
             sum((rel.spec->>'memory_mib')::bigint)::bigint AS memory_mib, \
             sum((rel.spec->>'cpu_millis')::bigint)::bigint AS cpu_millis, \
             array_agg(DISTINCT a.name) FILTER (WHERE r.state='running') AS apps \
           FROM grund_replicas r JOIN grund_releases rel ON rel.app_id=r.app_id AND rel.number=r.release \
           JOIN grund_apps a ON a.app_id=r.app_id \
           LEFT JOIN grund_stack_members member ON member.organisation_id=r.organisation_id AND member.app_id=r.app_id \
           WHERE r.organisation_id=$1 AND r.app_id<>$2 \
             AND ($4::uuid IS NULL OR member.stack_id IS DISTINCT FROM $4) \
           GROUP BY r.machine_id,member.stack_id), \
         stack_held AS ( \
           SELECT COALESCE(actual.machine_id,stack.machine_id) AS machine_id, \
             GREATEST(COALESCE(actual.memory_mib,0),COALESCE(stack.reserved_memory_mib,0)) AS memory_mib, \
             GREATEST(COALESCE(actual.cpu_millis,0),COALESCE(stack.reserved_cpu_millis,0)) AS cpu_millis, \
             COALESCE(actual.apps,'{}') AS apps \
           FROM actual FULL JOIN (SELECT * FROM grund_stacks WHERE organisation_id=$1 AND machine_id IS NOT NULL \
             AND stack_id NOT IN (SELECT stack_id FROM own_stack) \
             AND ($4::uuid IS NULL OR stack_id<>$4)) stack \
             ON stack.stack_id=actual.stack_id AND stack.machine_id=actual.machine_id), \
         held AS ( \
           SELECT machine_id,memory_mib,cpu_millis,apps FROM stack_held \
           UNION ALL \
           SELECT v.host_machine_id,v.memory_mib::bigint+$3,v.vcpus::bigint*1000,'{}'::text[] \
           FROM grund_vms v WHERE v.organisation_id=$1 AND (v.state='running' \
             OR COALESCE(v.observed_state,'') NOT IN ('stopped','exited','failed')) \
           UNION ALL \
           SELECT machine_id,(state->'request'->'release'->'spec'->>'memory_mib')::bigint, \
             (state->'request'->'release'->'spec'->>'cpu_millis')::bigint,'{}'::text[] \
           FROM grund_runs WHERE organisation_id=$1 AND outstanding) \
         SELECT machine_id,sum(memory_mib)::bigint AS memory_mib,sum(cpu_millis)::bigint AS cpu_millis, \
           COALESCE((SELECT array_agg(DISTINCT name) FROM held names CROSS JOIN LATERAL unnest(names.apps) name \
             WHERE names.machine_id=held.machine_id),'{}') AS apps \
         FROM held GROUP BY machine_id",
    )
    .bind(organisation_id)
    .bind(except_app)
    .bind(crate::agents::VM_MEMORY_OVERHEAD_MIB)
    .bind(except_stack)
    .fetch_all(executor)
    .await
}

/// What the organisation's other apps and its VMs hold on one machine.
#[derive(Debug, Clone, FromRow)]
pub struct Reservation {
    pub machine_id: Uuid,
    pub memory_mib: i64,
    pub cpu_millis: i64,
    /// The apps with a running (not draining) copy there, by name.
    pub apps: Vec<String>,
}

/// One line of an app's history.
#[derive(Debug, Clone, FromRow)]
pub struct ActivityRow {
    pub version: i64,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub detail: Value,
}

/// The app's history, newest first.
pub async fn activity_of(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    limit: i64,
) -> Result<Vec<ActivityRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT version, at, kind, detail FROM grund_app_activity WHERE app_id = $1 \
         ORDER BY version DESC LIMIT $2",
    )
    .bind(app_id)
    .bind(limit)
    .fetch_all(executor)
    .await
}

/// Stores the next version of a secret and returns its number.
pub async fn insert_secret(
    connection: &mut PgConnection,
    app_id: Uuid,
    organisation_id: Uuid,
    name: &str,
    seal: impl FnOnce(i32) -> Vec<u8>,
    created_by: Uuid,
) -> Result<(i32, DateTime<Utc>), sqlx::Error> {
    sqlx::query("SELECT 1 FROM grund_apps WHERE app_id = $1 FOR UPDATE")
        .bind(app_id)
        .execute(&mut *connection)
        .await?;
    let version: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(version), 0) + 1 FROM grund_app_secrets WHERE app_id = $1 AND name = $2",
    )
    .bind(app_id)
    .bind(name)
    .fetch_one(&mut *connection)
    .await?;
    let sealed = seal(version);
    sqlx::query_scalar(
        "INSERT INTO grund_app_secrets (app_id, organisation_id, name, version, sealed, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING created_at",
    )
    .bind(app_id)
    .bind(organisation_id)
    .bind(name)
    .bind(version)
    .bind(sealed)
    .bind(created_by)
    .fetch_one(connection)
    .await
    .map(|at| (version, at))
}

/// The newest version of each of the app's secrets.
#[tracing::instrument(name = "store.apps.latest_secrets", skip_all)]
pub async fn latest_secrets(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
) -> Result<Vec<(String, i32, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT ON (name) name, version, created_at FROM grund_app_secrets \
         WHERE app_id = $1 ORDER BY name, version DESC",
    )
    .bind(app_id)
    .fetch_all(executor)
    .await
}

/// One version of a secret, sealed.
pub async fn secret_value(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    name: &str,
    version: i32,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT sealed FROM grund_app_secrets WHERE app_id = $1 AND name = $2 AND version = $3",
    )
    .bind(app_id)
    .bind(name)
    .bind(version)
    .fetch_optional(executor)
    .await
}

/// A replica placed on `machine_id`, with its release's secret versions:
/// what GetReplicaSecrets may answer for.
pub async fn placed_replica(
    executor: impl PgExecutor<'_>,
    machine_id: Uuid,
    replica_id: Uuid,
) -> Result<Option<PlacedRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.replica_id, r.app_id, a.name AS app_name, r.slot, r.release, r.placement, r.state, \
           rel.spec, rel.image_digest, rel.secret_versions \
         FROM grund_replicas r \
         JOIN grund_apps a ON a.app_id = r.app_id \
         JOIN grund_releases rel ON rel.app_id = r.app_id AND rel.number = r.release \
         WHERE r.machine_id = $1 AND r.replica_id = $2",
    )
    .bind(machine_id)
    .bind(replica_id)
    .fetch_optional(executor)
    .await
}

#[cfg(test)]
mod hosted_loss_tests {
    use super::*;
    use grund_config::app::spec::{AppName, AppSettings};

    #[sqlx::test(migrations = "./migrations")]
    async fn stack_admission_combines_durable_peaks_actual_copies_and_whole_vms_once(
        pool: sqlx::PgPool,
    ) -> anyhow::Result<()> {
        let org = Uuid::now_v7();
        let machine = Uuid::now_v7();
        let stack_a = Uuid::now_v7();
        let stack_b = Uuid::now_v7();
        let empty_stack = Uuid::now_v7();
        let app_a = Uuid::now_v7();
        let mut connection = pool.acquire().await?;
        sqlx::query(
            "INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) \
             VALUES($1,'capacity-test','personal',clock_timestamp(),1)",
        )
        .bind(org)
        .execute(&mut *connection)
        .await?;
        sqlx::query(
            "INSERT INTO grund_machines(machine_id,pool,home_organisation_id,name,state,public_key, \
             pool_organisation_id,pool_name,minted_by,registered_at,key_registered_at,stream_version) \
             VALUES($1,'organisation',$2,'worker','active',repeat('a',64),$2,'worker','test',clock_timestamp(),clock_timestamp(),1)",
        )
        .bind(machine)
        .bind(org)
        .execute(&mut *connection)
        .await?;
        for (id, name, memory, cpu) in [
            (stack_a, "first", 512_i64, 200_i64),
            (stack_b, "second", 128, 100),
            (empty_stack, "pending", 96, 60),
        ] {
            sqlx::query(
                "INSERT INTO grund_stacks(organisation_id,stack_id,name,state,status,machine_id, \
                 reserved_memory_mib,reserved_cpu_millis,stream_version) \
                 VALUES($1,$2,$3,'{}','deploying',$4,$5,$6,1)",
            )
            .bind(org)
            .bind(id)
            .bind(name)
            .bind(machine)
            .bind(memory)
            .bind(cpu)
            .execute(&mut *connection)
            .await?;
        }
        for (id, name, owner, memory, cpu, state) in [
            (app_a, "main", Some(stack_a), 256, 200, "running"),
            (
                Uuid::now_v7(),
                "sibling",
                Some(stack_a),
                128,
                100,
                "draining",
            ),
            (Uuid::now_v7(), "other", Some(stack_b), 256, 80, "running"),
            (Uuid::now_v7(), "plain", None, 64, 25, "running"),
        ] {
            apply_app(
                id,
                1,
                &AppEvent::Created {
                    organisation_id: org,
                    name: AppName::parse(name)?,
                    settings: AppSettings::default(),
                    created_by: Uuid::nil(),
                    created_at: Utc::now(),
                },
                &mut connection,
            )
            .await?;
            sqlx::query(
                "INSERT INTO grund_releases(app_id,number,spec,image_digest,source,created_by,created_at) \
                 VALUES($1,1,$2,'sha256:'||repeat('a',64),'file',$3,clock_timestamp())",
            )
            .bind(id).bind(serde_json::json!({"memory_mib": memory, "cpu_millis": cpu}))
            .bind(Uuid::nil()).execute(&mut *connection).await?;
            sqlx::query(
                "INSERT INTO grund_replicas(replica_id,app_id,organisation_id,machine_id,slot,release,placement,state,placed_at) \
                 VALUES($1,$2,$3,$4,0,1,0,$5,clock_timestamp())",
            )
            .bind(Uuid::now_v7()).bind(id).bind(org).bind(machine).bind(state)
            .execute(&mut *connection).await?;
            if let Some(owner) = owner {
                sqlx::query(
                    "INSERT INTO grund_stack_members(organisation_id,stack_id,service,app_id,app_name,exclusive) \
                     VALUES($1,$2,$3,$4,$3,false)",
                )
                .bind(org).bind(owner).bind(name).bind(id).execute(&mut *connection).await?;
            }
        }
        let vm = Uuid::now_v7();
        let digest = "a".repeat(64);
        crate::agents::insert_vm(
            &mut *connection,
            &crate::agents::NewVm {
                vm_id: vm,
                organisation_id: org,
                host_machine_id: machine,
                name: "guest",
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 8,
                kernel_url: "https://artifacts.example/kernel",
                kernel_sha256: &digest,
                rootfs_url: "https://artifacts.example/rootfs",
                rootfs_sha256: &digest,
                created_by: Uuid::nil(),
            },
        )
        .await?;
        let held = reservations(&mut *connection, org, Uuid::nil()).await?;
        assert_eq!(held.len(), 1);
        assert_eq!((held[0].memory_mib, held[0].cpu_millis), (2080, 2485));
        assert_eq!(held[0].apps.len(), 3);
        assert!(!held[0].apps.iter().any(|name| name == "sibling"));
        let held = reservations(&mut *connection, org, app_a).await?;
        assert_eq!((held[0].memory_mib, held[0].cpu_millis), (1696, 2285));
        let held = reservations_for_stack(&mut *connection, org, Some(stack_a)).await?;
        assert_eq!((held[0].memory_mib, held[0].cpu_millis), (1568, 2185));
        crate::agents::set_vm_state(&mut *connection, vm, "stopped").await?;
        let held = reservations_for_stack(&mut *connection, org, Some(stack_a)).await?;
        assert_eq!((held[0].memory_mib, held[0].cpu_millis), (1568, 2185));
        sqlx::query("UPDATE grund_vms SET observed_state='exited' WHERE vm_id=$1")
            .bind(vm)
            .execute(&mut *connection)
            .await?;
        let held = reservations_for_stack(&mut *connection, org, Some(stack_a)).await?;
        assert_eq!((held[0].memory_mib, held[0].cpu_millis), (416, 185));
        assert!(
            reservations_for_stack(&mut *connection, Uuid::now_v7(), Some(stack_a))
                .await?
                .is_empty()
        );
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn app_loss_survives_projection_replay_with_host_and_completed_snapshot(
        pool: sqlx::PgPool,
    ) -> anyhow::Result<()> {
        let (app, org, volume) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let at = Utc::now();
        let mut connection = pool.acquire().await?;
        apply_app(
            app,
            1,
            &AppEvent::Created {
                organisation_id: org,
                name: AppName::parse("photos")?,
                settings: AppSettings::default(),
                created_by: Uuid::now_v7(),
                created_at: at,
            },
            &mut connection,
        )
        .await?;
        let loss = AppEvent::HostedVolumeLost {
            volume_id: volume,
            name: "data".into(),
            host_name: "lost-h1".into(),
            lost_at: at,
            snapshot_id: Some("completed-point".into()),
        };
        apply_app(app, 2, &loss, &mut connection).await?;
        apply_app(app, 2, &loss, &mut connection).await?;
        let row = app_by_name(&pool, org, "photos").await?.unwrap();
        assert_eq!(row.stream_version, 2);
        assert_eq!(row.lost_volumes.0.len(), 1);
        let loss = &row.lost_volumes.0[0];
        assert_eq!(loss.volume_id, volume);
        assert_eq!(loss.host_name, "lost-h1");
        assert_eq!(loss.lost_at.timestamp_micros(), at.timestamp_micros());
        assert_eq!(loss.snapshot_id.as_deref(), Some("completed-point"));
        assert!(!loss.empty_replacement_accepted);
        let accepted = AppEvent::HostedVolumeEmptyAccepted {
            volume_id: volume,
            actor: Uuid::now_v7(),
            accepted_at: at,
        };
        apply_app(app, 3, &accepted, &mut connection).await?;
        let accepted_row = app_by_name(&pool, org, "photos").await?.unwrap();
        assert!(accepted_row.lost_volumes.0[0].empty_replacement_accepted);
        assert!(
            app_by_name(&pool, Uuid::now_v7(), "photos")
                .await?
                .is_none()
        );
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn stack_stop_receipts_are_tenant_placement_operation_and_generation_fenced(
        pool: sqlx::PgPool,
    ) -> anyhow::Result<()> {
        let (org, stack, app, machine, replica, operation) = (
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
        );
        let mut connection = pool.acquire().await?;
        sqlx::query(
            "INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) \
            VALUES($1,'receipt-test','personal',clock_timestamp(),1)",
        )
        .bind(org)
        .execute(&mut *connection)
        .await?;
        apply_app(
            app,
            1,
            &AppEvent::Created {
                organisation_id: org,
                name: AppName::parse("owned")?,
                settings: AppSettings::default(),
                created_by: Uuid::nil(),
                created_at: Utc::now(),
            },
            &mut connection,
        )
        .await?;
        sqlx::query("INSERT INTO grund_machines(machine_id,pool,home_organisation_id,name,state,public_key, \
            pool_organisation_id,pool_name,minted_by,registered_at,key_registered_at,stream_version) \
            VALUES($1,'organisation',$2,'worker','active',repeat('a',64),$2,'worker','test',clock_timestamp(),clock_timestamp(),1)")
            .bind(machine).bind(org).execute(&mut *connection).await?;
        sqlx::query(
            "INSERT INTO grund_stacks(organisation_id,stack_id,name,state,status,stream_version) \
            VALUES($1,$2,'shop','{}','deploying',1)",
        )
        .bind(org)
        .bind(stack)
        .execute(&mut *connection)
        .await?;
        sqlx::query("INSERT INTO grund_stack_members(organisation_id,stack_id,service,app_id,app_name,exclusive, \
            operation_id,required_generation) VALUES($1,$2,'web',$3,'owned',true,$4,20)")
            .bind(org).bind(stack).bind(app).bind(operation).execute(&mut *connection).await?;
        sqlx::query("INSERT INTO grund_replicas(replica_id,app_id,organisation_id,machine_id,slot,release,placement,state,placed_at) \
            VALUES($1,$2,$3,$4,0,1,0,'draining',clock_timestamp())")
            .bind(replica).bind(app).bind(org).bind(machine).execute(&mut *connection).await?;
        crate::agents::lock_generation(&mut connection, machine).await?;
        crate::agents::store_document(
            &mut *connection,
            machine,
            100,
            Uuid::now_v7(),
            &[],
            &[0; 64],
            Utc::now(),
        )
        .await?;
        for (tenant, host, id, generation, op) in [
            (Uuid::now_v7(), machine, replica, 20, operation),
            (org, Uuid::now_v7(), replica, 20, operation),
            (org, machine, Uuid::now_v7(), 20, operation),
            (org, machine, replica, 19, operation),
            (org, machine, replica, 101, operation),
            (org, machine, replica, 20, Uuid::now_v7()),
        ] {
            assert!(
                !record_stack_receipt(&mut connection, tenant, host, id, generation, op).await?
            );
        }
        sqlx::query("UPDATE grund_replicas SET state='running' WHERE replica_id=$1")
            .bind(replica)
            .execute(&mut *connection)
            .await?;
        assert!(
            !record_stack_receipt(&mut connection, org, machine, replica, 20, operation).await?
        );
        sqlx::query("UPDATE grund_replicas SET state='draining' WHERE replica_id=$1")
            .bind(replica)
            .execute(&mut *connection)
            .await?;
        assert!(record_stack_receipt(&mut connection, org, machine, replica, 20, operation).await?);
        assert!(
            !record_stack_receipt(&mut connection, org, machine, replica, 20, operation).await?
        );
        sqlx::query(
            "UPDATE grund_stack_members SET operation_id=$2,required_generation=80 WHERE app_id=$1",
        )
        .bind(app)
        .bind(Uuid::now_v7())
        .execute(&mut *connection)
        .await?;
        assert!(
            !record_stack_receipt(&mut connection, org, machine, replica, 90, operation).await?
        );
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn owned_app_mutations_reject_before_the_decision_and_leave_no_partial_projection(
        pool: sqlx::PgPool,
    ) -> anyhow::Result<()> {
        use crate::work::{Work, WorkError};
        use grund_domain::app::{AppCommand, AppError};
        crate::migrate(&pool).await?;
        let events = crate::eventing::Log::new(pool.clone());
        let (app, org, stack) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let mut work = Work::begin(&events, Uuid::now_v7(), "test").await?;
        work.app(
            app,
            AppCommand::Create {
                actor: Uuid::nil(),
                organisation_id: org,
                name: AppName::parse("owned")?,
                settings: AppSettings::default(),
                at: Utc::now(),
            },
        )
        .await?;
        work.app(
            app,
            AppCommand::AssignStack {
                stack_id: stack,
                at: Utc::now(),
            },
        )
        .await?;
        work.commit().await?;
        let version = super::app(&pool, app).await?.unwrap().stream_version;
        for authorized_stack in [None, Some(Uuid::now_v7())] {
            let mut work = Work::begin(&events, Uuid::now_v7(), "test").await?;
            if let Some(stack_id) = authorized_stack {
                work.allow_stack(stack_id);
            }
            let result = work
                .app_decide(app, |_| -> Result<(Vec<AppEvent>, ()), AppError> {
                    panic!("an unauthorized decision must not run")
                })
                .await;
            assert!(matches!(
                result,
                Err(WorkError::App(AppError::StackOwned { stack_id })) if stack_id == stack
            ));
            drop(work);
            let row = super::app(&pool, app).await?.unwrap();
            assert_eq!(row.stream_version, version);
            assert_eq!(row.settings.0.copies, 1);
        }
        let mut work = Work::begin(&events, Uuid::now_v7(), "test").await?;
        work.allow_stack(stack);
        work.app(
            app,
            AppCommand::Configure {
                actor: Uuid::nil(),
                settings: AppSettings::default().with_copies(2)?,
                at: Utc::now(),
            },
        )
        .await?;
        work.commit().await?;
        assert_eq!(super::app(&pool, app).await?.unwrap().settings.0.copies, 2);
        let at = Utc::now();
        let mut work = Work::begin(&events, Uuid::now_v7(), "test").await?;
        work.allow_stack(stack);
        work.app(
            app,
            AppCommand::Delete {
                actor: Uuid::nil(),
                at,
                purge_after: at + chrono::Duration::days(7),
            },
        )
        .await?;
        work.commit().await?;
        let version = super::app(&pool, app).await?.unwrap().stream_version;
        let mut work = Work::begin(&events, Uuid::now_v7(), "test").await?;
        let result = work
            .app(
                app,
                AppCommand::Restore {
                    actor: Uuid::nil(),
                    at,
                },
            )
            .await;
        assert!(matches!(
            result,
            Err(WorkError::App(AppError::StackOwned { stack_id })) if stack_id == stack
        ));
        drop(work);
        let row = super::app(&pool, app).await?.unwrap();
        assert_eq!(row.stream_version, version);
        assert_eq!(
            row.deleted_at.unwrap().timestamp_micros(),
            at.timestamp_micros()
        );
        assert_eq!(row.settings.0.copies, 2);
        Ok(())
    }
}
