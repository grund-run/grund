use std::time::Duration;

use grund_config::app::spec::AppName;
use grund_domain::volume::{default_name, valid_name};
use grund_store::{
    backup::restore::{self, PointRefusal},
    volume_copies, volume_resources,
    volume_resources::OrganisationVolume,
};
use sqlx::PgConnection;
use uuid::Uuid;

use super::error::{ScratchError, missing, refused};

pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 3600);
pub const MAX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const MIN_TTL: Duration = Duration::from_secs(60);

pub fn ttl(ttl: Duration) -> Result<chrono::Duration, ScratchError> {
    let ttl = if ttl.is_zero() { DEFAULT_TTL } else { ttl };
    if !(MIN_TTL..=MAX_TTL).contains(&ttl) {
        return Err(ScratchError::Invalid(
            "a scratch copy lives between 1 minute and 7 days (168h)".into(),
        ));
    }
    chrono::Duration::from_std(ttl).map_err(|e| ScratchError::Internal(e.into()))
}

pub fn stack_name(stack: &str) -> Result<(), ScratchError> {
    let parsed = AppName::parse(stack).ok();
    let starts = stack.as_bytes().first().is_some_and(u8::is_ascii_lowercase);
    if parsed.is_none_or(|p| p.as_str() != stack) || !starts {
        return Err(ScratchError::Invalid(
            "a stack name starts with a lowercase letter; lowercase letters, digits and single hyphens, at most 32 characters".into(),
        ));
    }
    Ok(())
}

pub fn copy_name(name: Option<String>, source: &str, id: Uuid) -> Result<String, ScratchError> {
    let name = name.unwrap_or_else(|| {
        let tag = id.simple().to_string();
        default_name(&[source, "copy", &tag[tag.len() - 6..]])
    });
    if !valid_name(&name) {
        return Err(ScratchError::Invalid(
            "a volume name is a lowercase DNS label of at most 63 characters".into(),
        ));
    }
    Ok(name)
}

pub async fn names_free(
    conn: &mut PgConnection,
    org: Uuid,
    (name, stack): (&str, &str),
) -> Result<(), ScratchError> {
    if volume_resources::organisation_volume(&mut *conn, org, name)
        .await?
        .is_some()
    {
        return Err(refused(format!("a volume named {name} already exists")));
    }
    let exists = grund_store::stacks::by_name(&mut *conn, org, stack).await?;
    let scratch = volume_copies::find(&mut *conn, org, volume_copies::Key::Stack(stack)).await?;
    if exists.is_some() && scratch.is_empty() {
        return Err(refused(format!(
            "stack {stack} already exists; name a new scratch stack, which expiry deletes with the copy"
        )));
    }
    Ok(())
}

pub fn source_machine(source: &OrganisationVolume) -> Result<Uuid, ScratchError> {
    let row = &source.row;
    if row.size_gib.is_some() {
        return Err(refused(
            "hosted volumes have no scratch copies yet; restore with grund volume restore APP VOLUME SNAPSHOT",
        ));
    }
    if row.lost_host_id.is_some() || !matches!(row.status.as_str(), "attached" | "available") {
        let name = row.volume_name.as_deref().unwrap_or(&row.name);
        return Err(refused(format!(
            "volume {name} is {}; only an attached or available volume is copied",
            row.status
        )));
    }
    row.machine_id
        .ok_or_else(|| refused("the source was never placed on a machine"))
}

pub async fn point(
    conn: &mut PgConnection,
    (org, source): (Uuid, Uuid),
    snapshot: Option<String>,
) -> Result<String, ScratchError> {
    let snapshot = match snapshot {
        Some(snapshot) => snapshot,
        None => restore::newest_point(&mut *conn, org, source)
            .await?
            .ok_or_else(|| {
                refused("the volume has no verified recovery point; set up its backup first")
            })?,
    };
    match restore::check_point(conn, (org, source), &snapshot).await? {
        Ok(()) => Ok(snapshot),
        Err(PointRefusal::Missing) => {
            Err(missing("no such verified recovery point of this volume"))
        }
        Err(PointRefusal::Pruning) => Err(refused(
            "this point is being pruned; choose a newer one with grund volume backups",
        )),
    }
}
