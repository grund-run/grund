//! Catalogue-specific stack options and the templates each one belongs to.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::refuse;
use crate::app::file::{Memory, amount_mib};
use crate::app::spec::SpecError;

/// The bounds of `max_slot_wal_keep_size`, in MiB: 64 MiB to 1 TiB.
pub const WAL_KEEP_MIB: std::ops::RangeInclusive<u64> = 64..=1024 * 1024;

/// Catalogue-specific options; omitted options preserve the template's defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateSettings {
    #[serde(default)]
    pub jetstream: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin: bool,
    /// PostgreSQL 18: run with `wal_level=logical` and let the app's role
    /// create publications and logical replication slots.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub logical_replication: bool,
    /// PostgreSQL 18 with logical replication: the most WAL a slot may hold
    /// back, for example 4 GiB. Default 2 GiB, or a quarter of a smaller
    /// hosted volume. A slot that falls further behind is invalidated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slot_wal_keep_size: Option<Memory>,
}

const OPTIONS: [(&str, &str, &str); 4] = [
    ("jetstream", "nats", "the NATS template"),
    ("admin", "clickhouse", "the ClickHouse template"),
    (
        "logical_replication",
        "postgres-18",
        "the PostgreSQL 18 template",
    ),
    (
        "max_slot_wal_keep_size",
        "postgres-18",
        "the PostgreSQL 18 template",
    ),
];

impl TemplateSettings {
    fn set(&self, option: &str) -> bool {
        match option {
            "jetstream" => self.jetstream,
            "admin" => self.admin,
            "logical_replication" => self.logical_replication,
            _ => self.max_slot_wal_keep_size.is_some(),
        }
    }

    pub(crate) fn validate(&self, field: &str, template: Option<&str>) -> Result<(), SpecError> {
        if !OPTIONS.iter().any(|(_, key, _)| template == Some(*key)) {
            return refuse(
                format!("{field}.settings"),
                "settings require the NATS, ClickHouse or PostgreSQL 18 template",
            );
        }
        for (option, key, title) in OPTIONS {
            if self.set(option) && template != Some(key) {
                return refuse(
                    format!("{field}.settings.{option}"),
                    format!("{option} requires {title}"),
                );
            }
        }
        if self.max_slot_wal_keep_size.is_some() && !self.logical_replication {
            return refuse(
                format!("{field}.settings.max_slot_wal_keep_size"),
                "max_slot_wal_keep_size requires logical_replication: true",
            );
        }
        self.wal_keep_mib(field).map(|_| ())
    }

    /// The configured `max_slot_wal_keep_size` in MiB, when one is given.
    pub fn max_slot_wal_keep_size_mib(&self) -> Option<u64> {
        self.wal_keep_mib("").ok().flatten()
    }

    fn wal_keep_mib(&self, field: &str) -> Result<Option<u64>, SpecError> {
        let Some(amount) = &self.max_slot_wal_keep_size else {
            return Ok(None);
        };
        let field = format!("{field}.settings.max_slot_wal_keep_size");
        let mib = amount_mib(field.clone(), amount)?;
        if !WAL_KEEP_MIB.contains(&mib) {
            return refuse(field, "use 64 MiB to 1024 GiB");
        }
        Ok(Some(mib))
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
