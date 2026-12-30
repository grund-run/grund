use std::collections::BTreeMap;

use grund_config::stack::{self, Definition};
use grund_domain::stack::Stack;
use uuid::Uuid;

use super::Error;

pub(super) type Declared = BTreeMap<String, String>;

pub(super) fn targets(definition: &Definition) -> impl Iterator<Item = (usize, &str, &str)> {
    definition
        .public
        .iter()
        .enumerate()
        .flat_map(|(index, target)| {
            target
                .hosts
                .iter()
                .map(move |host| (index, host.as_str(), target.service.as_str()))
        })
}

pub(super) fn of_definition(definition: &Definition) -> Declared {
    targets(definition)
        .map(|(_, host, service)| (host.to_owned(), service.to_owned()))
        .collect()
}

pub(super) fn of_revision(stack: &Stack, number: u32) -> Result<Declared, Error> {
    let Some(revision) = stack.revisions.get(&number) else {
        return Ok(Declared::new());
    };
    Ok(of_definition(&stack::parse(&revision.yaml)?))
}

pub(super) fn service_apps(stack: &Stack) -> BTreeMap<&str, Uuid> {
    stack
        .revisions
        .get(&stack.desired_revision)
        .into_iter()
        .flat_map(|revision| revision.services.iter())
        .map(|(name, service)| (name.as_str(), service.app_id))
        .collect()
}
