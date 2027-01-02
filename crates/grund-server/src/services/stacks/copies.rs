use grund_config::{app::spec::AppSpec, stack};
use grund_domain::app::templates::{Template, copy};
use grund_store::volume_copies;
use sqlx::PgExecutor;
use uuid::Uuid;

use super::Error;

pub(super) fn claimed_volume(
    stack: &str,
    service: &str,
    definition: &stack::Service,
) -> Option<String> {
    let data = definition.app.volumes.get("data")?;
    data.existing.then(|| {
        data.name
            .clone()
            .unwrap_or_else(|| grund_domain::volume::default_name(&[stack, service, "data"]))
    })
}

pub(super) async fn configure(
    executor: impl PgExecutor<'_>,
    (org, stack, service): (Uuid, &str, &str),
    definition: &stack::Service,
    (template, spec): (&Template, &mut AppSpec),
) -> Result<(), Error> {
    template.configure(spec, definition.settings.as_ref());
    if template.family != "postgres" {
        return Ok(());
    }
    let Some(name) = claimed_volume(stack, service, definition) else {
        return Ok(());
    };
    let live = volume_copies::one(executor, org, volume_copies::Key::Named(&name)).await?;
    if live.is_some_and(|copy| copy.stack_name == stack) {
        copy::configure(template, spec);
    }
    Ok(())
}

#[cfg(test)]
#[path = "copies_tests.rs"]
mod tests;
