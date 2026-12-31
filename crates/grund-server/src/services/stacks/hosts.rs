//! Declared public hosts (grund-docs design/declarative-stacks.md §6). A
//! deploy binds each `public[].hosts` name to its service when the stack's
//! organisation holds the most specific verified domain covering it, and
//! unbinds the names the previous revision declared and this one does not:
//! the file is the source of truth. A stack that declares no hosts, now or
//! before, is left exactly as it was, including names bound by hand. Grund
//! never writes DNS.

mod bind;
mod claim;
mod declared;
mod ownership;
mod unbind;

use grund_config::stack::Definition;
use grund_store::{stacks as store, work::Work};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Error, Stacks};
use crate::services::domains::DomainsState;
use declared::Declared;

/// Hosts a deploy binds or unbinds, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostChanges {
    /// Newly declared hosts, or hosts that move to another public service.
    pub added: Vec<String>,
    /// Hosts the current revision declared and the file no longer does.
    pub removed: Vec<String>,
}

impl HostChanges {
    fn between(before: &Declared, next: &Declared) -> Self {
        Self {
            added: next
                .iter()
                .filter(|(host, service)| before.get(*host) != Some(*service))
                .map(|(host, _)| host.clone())
                .collect(),
            removed: before
                .keys()
                .filter(|host| !next.contains_key(*host))
                .cloned()
                .collect(),
        }
    }
}

impl Stacks {
    pub(super) async fn host_changes(
        &self,
        org: Uuid,
        definition: &Definition,
        old: Option<&store::Row>,
    ) -> Result<HostChanges, Error> {
        let before = old.map_or_else(
            || Ok(Default::default()),
            |row| declared::of_revision(&row.state.0, row.state.0.desired_revision),
        )?;
        let next = declared::of_definition(definition);
        if !next.is_empty() {
            let mut connection = self.state.pool.acquire().await?;
            ownership::require_all(&mut connection, org, definition).await?;
        }
        Ok(HostChanges::between(&before, &next))
    }

    pub(super) async fn hosts(
        &self,
        work: &mut Work<'_>,
        actor: Uuid,
        stack_id: Uuid,
    ) -> Result<(), Error> {
        let stack = work.load_stack(stack_id).await?;
        let before = declared::of_revision(&stack, stack.desired_revision.saturating_sub(1))?;
        let desired = stack.revisions.get(&stack.desired_revision);
        let definition = &grund_config::stack::parse(&desired.ok_or(Error::NotFound)?.yaml)?;
        let next = declared::of_definition(definition);
        if before.is_empty() && next.is_empty() {
            return Ok(());
        }
        let org = stack.organisation_id;
        ownership::require_all(work.sql(), org, definition).await?;
        let domains = self.state.domains();
        let apps = declared::service_apps(&stack);
        let mut touched = Vec::new();
        for (index, host, service) in declared::targets(definition) {
            let app_id = *apps.get(service).ok_or(Error::Conflict)?;
            let target = bind::Target {
                org,
                stack_id,
                app_id,
                host,
                field: format!("stack.public[{index}].hosts"),
            };
            touched.extend(bind::bind(&self.state, &domains, work, actor, &target).await?);
        }
        for host in before.keys().filter(|host| !next.contains_key(*host)) {
            let target = unbind::Target {
                org,
                stack_id,
                host,
            };
            touched.extend(unbind::unbind(&domains, work, actor, &target).await?);
        }
        touched.sort_unstable();
        touched.dedup();
        domains.publish_apps(work.sql(), &touched).await?;
        Ok(())
    }
}
