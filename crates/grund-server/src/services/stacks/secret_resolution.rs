//! A stack service's `secrets: {VAR: name}` bindings that its backing app
//! cannot answer: the organisation's secret of that name is pinned instead
//! (grund-docs design/org-secrets.md). The app's own secret always wins, so
//! a stack that never used organisation secrets pins what it pinned before.
//! Each new organisation pin is audited as a reference.

use grund_store::{
    organisation_secret_audit::{self as audit, Act},
    organisation_secret_changes::secret_id,
};

use super::*;
use crate::services::secret_sources;

/// Who resolves, for which service, and the one service a deploy is
/// limited to, if any.
pub struct Resolver<'a> {
    pub org: Uuid,
    pub actor: Uuid,
    pub service: &'a str,
    pub selected: Option<&'a str>,
}

impl Resolver<'_> {
    /// Pins the organisation's newest version for each binding of `service`
    /// that has no app pin, launch value or app secret of that name, and
    /// refreshes the organisation pins it has. A binding nothing answers is
    /// refused. A service whose pins move is added to `changed`.
    pub async fn resolve(
        &self,
        connection: &mut PgConnection,
        service: &mut Service,
        inputs: &[InputSecret],
        changed: &mut Vec<String>,
    ) -> Result<(), Error> {
        let other = self.selected.is_some_and(|s| s != self.service);
        if other || service.template.is_some() {
            return Ok(());
        }
        let bindings: Vec<String> = service
            .release
            .spec
            .secrets
            .iter()
            .map(|binding| binding.secret.clone())
            .filter(|secret| !secret.starts_with("stack-ref-"))
            .filter(|secret| {
                !inputs
                    .iter()
                    .any(|i| i.service == self.service && i.name == *secret)
            })
            .collect();
        let mut moved = false;
        for secret in bindings {
            moved |= self.pin(connection, service, &secret).await?;
        }
        if moved && !changed.iter().any(|c| c == self.service) {
            changed.push(self.service.to_string());
        }
        Ok(())
    }

    async fn pin(
        &self,
        connection: &mut PgConnection,
        service: &mut Service,
        secret: &str,
    ) -> Result<bool, Error> {
        let pins = &service.release.secret_versions;
        let existing = pins.iter().position(|pin| pin.name == secret);
        if existing.is_some_and(|at| pins[at].source.is_app())
            || existing.is_none() && own_secret(connection, service.app_id, secret).await?
        {
            return Ok(false);
        }
        let Some(pin) = secret_sources::fallback(&mut *connection, self.org, secret).await? else {
            return match existing {
                Some(_) => Ok(false),
                None => Err(self.missing(connection, secret).await?),
            };
        };
        let pins = &mut service.release.secret_versions;
        match existing {
            Some(at) if pins[at] == pin => return Ok(false),
            Some(at) => pins[at] = pin.clone(),
            None => pins.push(pin.clone()),
        }
        self.audit(connection, &pin).await?;
        Ok(true)
    }

    async fn missing(&self, connection: &mut PgConnection, secret: &str) -> Result<Error, Error> {
        let slug: String =
            sqlx::query_scalar("SELECT slug FROM grund_organisations WHERE organisation_id=$1")
                .bind(self.org)
                .fetch_one(connection)
                .await?;
        Ok(invalid(
            format!("stack.services.{}.secrets", self.service),
            format!("org secret {secret} missing in {slug}"),
        ))
    }

    async fn audit(&self, connection: &mut PgConnection, pin: &SecretVersion) -> Result<(), Error> {
        let Some(secret_id) = secret_id(&mut *connection, self.org, &pin.name).await? else {
            return Ok(());
        };
        let act = Act {
            organisation_id: self.org,
            actor: self.actor,
            action: "reference",
            secret_id,
            name: &pin.name,
            version: Some(pin.version as i32),
            detail: self.service,
        };
        Ok(audit::record(connection, act).await?)
    }
}

async fn own_secret(
    connection: &mut PgConnection,
    app_id: Uuid,
    secret: &str,
) -> Result<bool, Error> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM grund_app_secrets WHERE app_id=$1 AND name=$2)",
    )
    .bind(app_id)
    .bind(secret)
    .fetch_one(connection)
    .await?)
}
