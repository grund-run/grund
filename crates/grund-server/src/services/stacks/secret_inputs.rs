use std::collections::BTreeSet;

use grund_config::{app::spec::MAX_SECRET_BYTES, stack::Definition};
use grund_domain::stack::Revision;

use super::{Error, InputSecret, invalid};

pub(super) fn admit(
    secrets: &[InputSecret],
    definition: &Definition,
    revision: &Revision,
    selected: Option<&str>,
    changed: &mut Vec<String>,
) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for secret in secrets {
        if !seen.insert((secret.service.as_str(), secret.name.as_str()))
            || !well_formed(secret, revision, selected)
        {
            return Err(invalid(
                "secrets",
                "invalid, duplicate or out-of-scope secret input",
            ));
        }
        if supplies_template_credential(secret, definition, revision) {
            return Err(invalid(
                "secrets",
                "template credentials cannot be supplied",
            ));
        }
        if !referenced(secret, revision) {
            return Err(invalid(
                "secrets",
                "input is not referenced by the target service",
            ));
        }
        if !changed.contains(&secret.service) {
            changed.push(secret.service.clone());
        }
    }
    Ok(())
}

fn well_formed(secret: &InputSecret, revision: &Revision, selected: Option<&str>) -> bool {
    revision.services.contains_key(&secret.service)
        && selected.is_none_or(|s| s == secret.service)
        && grund_config::app::spec::secret_name_ok(&secret.name)
        && !secret.name.starts_with("stack-ref-")
        && secret.value.len() <= MAX_SECRET_BYTES
        && !secret.value.contains('\0')
}

fn supplies_template_credential(
    secret: &InputSecret,
    definition: &Definition,
    revision: &Revision,
) -> bool {
    revision.services[&secret.service]
        .template
        .as_deref()
        .and_then(|id| {
            grund_domain::app::templates::resolve(
                id,
                definition.services[&secret.service].settings.as_ref(),
            )
        })
        .is_some_and(|template| {
            template
                .secret_variables
                .iter()
                .any(|variable| crate::services::apps::secret_name_for(variable) == secret.name)
        })
}

fn referenced(secret: &InputSecret, revision: &Revision) -> bool {
    revision.services[&secret.service]
        .release
        .spec
        .secrets
        .iter()
        .any(|s| s.secret == secret.name)
}
