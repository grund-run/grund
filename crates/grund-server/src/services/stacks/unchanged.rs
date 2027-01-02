use super::*;
use secret_resolution::Resolver;

pub(super) struct Proposal<'a> {
    pub definition: &'a Definition,
    pub revision: &'a Revision,
    pub changed: &'a [String],
    pub before: Option<&'a store::Row>,
    pub expected: Option<i64>,
    pub directed: bool,
}

pub(super) fn directed(
    selected: Option<&str>,
    refresh: Option<&str>,
    secrets: &[InputSecret],
    removals: &[String],
) -> bool {
    selected.is_some() || refresh.is_some() || !secrets.is_empty() || !removals.is_empty()
}

pub(super) fn settled(stack: &Stack) -> bool {
    stack.status == Status::Ready
        && stack.operation.is_none()
        && stack.applied_revision == stack.desired_revision
        && !stack.closed()
}

impl Proposal<'_> {
    pub(super) fn matching(&self) -> Option<&store::Row> {
        let row = self.before?;
        let stack = &row.state.0;
        let desired = stack.revisions.get(&stack.desired_revision)?;
        let same = !self.directed
            && self.changed.is_empty()
            && self.expected == Some(row.stream_version)
            && settled(stack)
            && desired.services == self.revision.services
            && desired.public_service == self.revision.public_service
            && desired.public_port == self.revision.public_port
            && stack::parse(&desired.yaml).is_ok_and(|d| d == *self.definition);
        same.then_some(row)
    }
}

impl Stacks {
    pub(super) async fn unchanged(
        &self,
        org: Uuid,
        proposal: &Proposal<'_>,
        (key, digest): (&str, &[u8]),
        allowed_apps: Option<&[String]>,
    ) -> Result<Option<StackView>, Error> {
        let Some(row) = proposal.matching() else {
            return Ok(None);
        };
        if self.pins_move(org, proposal.revision).await? {
            return Ok(None);
        }
        let machines = StackMachines::new(&self.state, org);
        let mut view = self.view(row.clone(), allowed_apps, &machines).await?;
        view.machine_id = row.state.0.machine_id;
        view.unchanged = true;
        let stored = self.settle_receipt(org, key, digest, &view).await?;
        self.public_receipt(org, stored).await.map(Some)
    }

    async fn pins_move(&self, org: Uuid, revision: &Revision) -> Result<bool, Error> {
        let mut connection = self.state.pool.acquire().await?;
        for (name, service) in &revision.services {
            let resolver = Resolver {
                org,
                actor: Uuid::nil(),
                service: name,
                selected: None,
            };
            for secret in resolver.bindings(service, &[]) {
                match resolver.desired(&mut connection, service, &secret).await {
                    Ok(None) => {}
                    Ok(Some(_)) | Err(Error::Invalid(_)) => return Ok(true),
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
