//! PostgreSQL 18 with logical replication, a stack's opt-in: `wal_level=logical`,
//! a bounded WAL hold per slot, and the app's role allowed to create slots
//! and publications. Omitting it keeps the default template's spec bytes.

use grund_config::app::spec::AppSpec;
use grund_config::stack::TemplateSettings;

use super::{CATALOGUE, Template, set_env};

/// The nonsecret script the logical command evaluates as its last step.
pub const SETUP: &str = "GRUND_POSTGRES_LOGICAL_SETUP";
/// The most WAL one slot may retain, in MiB.
pub const WAL_KEEP: &str = "GRUND_POSTGRES_MAX_SLOT_WAL_KEEP_SIZE";
/// The default `max_slot_wal_keep_size` in MiB, when the volume can hold it.
pub const DEFAULT_WAL_KEEP_MIB: u64 = 2048;

/// The PostgreSQL 18 template serving with logical replication.
pub const POSTGRES_18_LOGICAL: Template = Template {
    command: &[
        "/bin/sh",
        "-ec",
        concat!(
            include_str!("../postgres-start.sh"),
            "eval \"$GRUND_POSTGRES_LOGICAL_SETUP\"\n"
        ),
    ],
    env: &[
        ("POSTGRES_USER", "grund"),
        ("POSTGRES_DB", "grund"),
        ("PGDATA", "/var/lib/postgresql/data/pgdata"),
        (SETUP, include_str!("../postgres-logical.sh")),
    ],
    ..CATALOGUE[4]
};

/// Sets the slot WAL limit of a logical service: the stack's value, else
/// 2 GiB, or a quarter of a hosted volume smaller than 8 GiB.
pub fn configure(spec: &mut AppSpec, settings: Option<&TemplateSettings>) {
    if !spec.env.iter().any(|env| env.name == SETUP) {
        return;
    }
    let mib = settings
        .and_then(TemplateSettings::max_slot_wal_keep_size_mib)
        .unwrap_or_else(|| default_wal_keep_mib(spec));
    set_env(spec, WAL_KEEP, mib.to_string());
}

fn default_wal_keep_mib(spec: &AppSpec) -> u64 {
    spec.volumes
        .first()
        .and_then(|volume| volume.size_gib)
        .map_or(DEFAULT_WAL_KEEP_MIB, |gib| {
            (gib * 1024 / 4).clamp(64, DEFAULT_WAL_KEEP_MIB)
        })
}

#[cfg(test)]
#[path = "logical_tests.rs"]
mod tests;
