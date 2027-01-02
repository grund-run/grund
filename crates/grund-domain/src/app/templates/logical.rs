//! How a stack serves its PostgreSQL 18: through a start step that keeps
//! `wal_level=logical` while replication slots remain, and with logical
//! replication when the stack opts in: a bounded WAL hold per slot, and the
//! app's role allowed to create slots and publications. The catalogue spec
//! for apps outside stacks is unchanged.

use grund_config::app::spec::AppSpec;
use grund_config::stack::TemplateSettings;

use super::{Template, set_env};

/// The nonsecret script a stack's PostgreSQL 18 evaluates as its last step.
pub const SERVE: &str = "GRUND_POSTGRES_SERVE";
/// `on` serves with logical replication; omitted, it is off.
pub const SWITCH: &str = "GRUND_POSTGRES_LOGICAL_REPLICATION";
/// The most WAL one slot may retain, in MiB.
pub const WAL_KEEP: &str = "GRUND_POSTGRES_MAX_SLOT_WAL_KEEP_SIZE";
/// The default `max_slot_wal_keep_size` in MiB, when the volume can hold it.
pub const DEFAULT_WAL_KEEP_MIB: u64 = 2048;

pub(super) const SCRIPT: &str = concat!(
    include_str!("../postgres-start.sh"),
    "eval \"$GRUND_POSTGRES_SERVE\"\n"
);

/// Points a stack's PostgreSQL 18 at the serve step, and switches logical
/// replication on with its slot WAL limit when the settings ask: the stack's
/// value, else 2 GiB, or a quarter of a hosted volume smaller than 8 GiB.
pub fn configure(template: &Template, spec: &mut AppSpec, settings: Option<&TemplateSettings>) {
    if template.key != "postgres-18" {
        return;
    }
    if let Some(script) = spec.command.get_mut(2) {
        *script = SCRIPT.into();
    }
    set_env(spec, SERVE, include_str!("../postgres-serve.sh").into());
    let Some(settings) = settings.filter(|settings| settings.logical_replication) else {
        spec.env
            .retain(|env| env.name != SWITCH && env.name != WAL_KEEP);
        return;
    };
    let mib = settings
        .max_slot_wal_keep_size_mib()
        .unwrap_or_else(|| default_wal_keep_mib(spec));
    set_env(spec, SWITCH, "on".into());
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
