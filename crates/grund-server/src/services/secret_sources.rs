//! Where a release's pinned secret is kept ([`SecretSource`]) and how its
//! value is read back: the backing app's own store, or the organisation's
//! [`SecretBackend`]. Every reader of pinned values (replicas, runs, stack
//! checks) and the stack resolver's fallback go through here, so another
//! source is added in this one place.

use anyhow::Context;
use grund_domain::app::{SecretSource, SecretVersion};
use grund_store::{apps, organisation_secrets};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    services::{
        apps::open as open_app,
        secret_backend::{SecretBackend, SecretRef},
        secret_native::Native,
    },
    state::State,
};

/// The newest version of `name` in the sources a stack service falls back
/// to when its app has no secret of that name, or `None` when none has it.
pub async fn fallback(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<SecretVersion>, sqlx::Error> {
    let versions = Native::versions_in(executor, organisation_id, name).await?;
    Ok(versions.first().map(|newest| SecretVersion {
        name: name.to_string(),
        version: newest.version as u32,
        source: SecretSource::Organisation,
    }))
}

/// The sealed bytes of the version a pin names, or `None` when it is not
/// stored.
pub async fn sealed(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    app_id: Uuid,
    pin: &SecretVersion,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let version = pin.version as i32;
    match pin.source {
        SecretSource::App => apps::secret_value(executor, app_id, &pin.name, version).await,
        SecretSource::Organisation => {
            organisation_secrets::stored(executor, organisation_id, &pin.name, Some(version))
                .await
                .map(|stored| stored.map(|stored| stored.envelope.ciphertext))
        }
    }
}

/// The plaintext a pin names, or `None` when that version is not stored.
/// A stored value that does not open with this instance's keys is an error.
pub async fn value(
    executor: impl PgExecutor<'_>,
    state: &State,
    organisation_id: Uuid,
    app_id: Uuid,
    pin: &SecretVersion,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let version = pin.version as i32;
    if pin.source == SecretSource::Organisation {
        let reference = SecretRef {
            name: &pin.name,
            version: Some(pin.version),
        };
        let resolved = Native::new(state)
            .resolve(organisation_id, reference)
            .await?;
        return Ok(resolved.map(|resolved| resolved.value));
    }
    let Some(sealed) = apps::secret_value(executor, app_id, &pin.name, version).await? else {
        return Ok(None);
    };
    let key = crate::services::sealing::key(&state.secret, "app-secrets");
    open_app(&key, app_id, &pin.name, version, &sealed)
        .map(|value| Some(Zeroizing::new(value)))
        .context("a stored secret does not open with this instance's key")
}

/// Whether every pin's version is stored.
pub async fn all_stored(
    connection: &mut PgConnection,
    organisation_id: Uuid,
    app_id: Uuid,
    pins: &[SecretVersion],
) -> Result<bool, sqlx::Error> {
    for pin in pins {
        if sealed(&mut *connection, organisation_id, app_id, pin)
            .await?
            .is_none()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// How many pins are kept in the app's own store.
pub fn app_pins(pins: &[SecretVersion]) -> usize {
    pins.iter().filter(|pin| pin.source.is_app()).count()
}

/// The text a pin names, or `None` when it is not stored, does not open
/// or is not UTF-8.
pub async fn text(
    executor: impl PgExecutor<'_>,
    state: &State,
    organisation_id: Uuid,
    app_id: Uuid,
    pin: &SecretVersion,
) -> Option<String> {
    let value = value(executor, state, organisation_id, app_id, pin)
        .await
        .ok()??;
    String::from_utf8(value.to_vec()).ok()
}
