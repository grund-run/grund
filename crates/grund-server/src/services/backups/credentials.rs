use anyhow::Context;
use grund_store::backup::BackupConfig;
use ring::aead::LessSafeKey;
use uuid::Uuid;

use crate::{secrets::SecretKey, services::sealing};

pub(super) const APP_BOUND: i16 = 1;
pub(super) const CURRENT: i16 = 2;

type Associated = fn(&Binding, &str) -> String;

pub(super) const WRITTEN: i16 = APP_BOUND;
const WRITE: Associated = app_bound;

pub(super) struct Binding {
    pub(super) org: Uuid,
    pub(super) app: Uuid,
    pub(super) volume: Uuid,
    pub(super) version: i64,
}

impl From<&BackupConfig> for Binding {
    fn from(c: &BackupConfig) -> Self {
        Self {
            org: c.organisation_id,
            app: c.app_id,
            volume: c.volume_id,
            version: c.version,
        }
    }
}

pub(super) struct Credentials {
    key: LessSafeKey,
}

impl Credentials {
    pub(super) fn new(secret: &SecretKey) -> Self {
        Self {
            key: sealing::key(secret, "volume-backups"),
        }
    }

    pub(super) fn seal(&self, binding: &Binding, field: &str, plain: &str) -> Vec<u8> {
        let aad = WRITE(binding, field);
        sealing::seal(&self.key, aad.as_bytes(), plain.as_bytes())
    }

    pub(super) fn open(
        &self,
        c: &BackupConfig,
        field: &str,
        sealed: &[u8],
    ) -> anyhow::Result<String> {
        let associated: Associated = match c.credential_seal {
            APP_BOUND => app_bound,
            CURRENT => current,
            other => anyhow::bail!("unknown backup credential sealing {other}"),
        };
        let aad = associated(&c.into(), field);
        let plain = sealing::open(&self.key, aad.as_bytes(), sealed)
            .context("stored backup credential does not open under instance secret")?;
        Ok(String::from_utf8(plain)?)
    }
}

fn app_bound(b: &Binding, field: &str) -> String {
    let Binding {
        org,
        app,
        volume,
        version,
    } = b;
    format!("grund-volume-backup-v1\n{org}\n{app}\n{volume}\n{version}\n{field}")
}

fn current(b: &Binding, field: &str) -> String {
    let Binding {
        org,
        volume,
        version,
        ..
    } = b;
    format!("grund-volume-backup-v2\n{org}\n{volume}\n{version}\n{field}")
}

#[cfg(test)]
pub(super) mod tests;
