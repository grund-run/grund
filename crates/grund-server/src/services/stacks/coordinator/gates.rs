use super::*;

pub(super) struct GatePlan {
    pub ready: bool,
    pub gates: Vec<(String, bool, Option<Uuid>)>,
}

impl GatePlan {
    pub fn status(&self) -> Status {
        if self.ready {
            Status::Ready
        } else {
            Status::Degraded
        }
    }
}

impl Stacks {
    pub(super) async fn gate_plan(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
    ) -> Result<GatePlan, Error> {
        let mut health = BTreeMap::new();
        for (name, service) in &revision.services {
            let app = work.load_app(service.app_id).await?;
            let number = app.target().unwrap_or(service.release.number);
            let ready = self
                .service_ready(work, service, (number, false), turn.now)
                .await?;
            health.insert(name.clone(), ready);
        }
        let mut gates = Vec::new();
        for member in store::members(&mut **work.sql(), turn.org, turn.id).await? {
            let Some(service) = revision.services.get(&member.service) else {
                continue;
            };
            let enabled = service
                .depends_on
                .iter()
                .all(|name| health.get(name) == Some(&true));
            if member.enabled != enabled || member.stopping {
                gates.push((member.service, enabled, member.operation_id));
            }
        }
        let ready = health.values().all(|ready| *ready);
        Ok(GatePlan { ready, gates })
    }

    pub(super) async fn maintain_gates(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
    ) -> Result<Status, Error> {
        let plan = self.gate_plan(work, turn, revision).await?;
        for (service, enabled, operation) in &plan.gates {
            store::gate(
                work.sql(),
                turn.org,
                turn.id,
                service,
                *enabled,
                false,
                *operation,
            )
            .await?;
        }
        Ok(plan.status())
    }

    pub(super) async fn maintain_active_gates(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        op: &Operation,
    ) -> Result<(), Error> {
        for member in store::members(&mut **work.sql(), turn.org, turn.id).await? {
            let Some(service) = revision.services.get(&member.service) else {
                continue;
            };
            let turn_reached = op
                .order
                .iter()
                .position(|name| name == &member.service)
                .is_none_or(|position| position <= op.cursor);
            let enabled = turn_reached
                && (op.compensating
                    || self
                        .dependencies_ready(work, (revision, op), service, turn.now)
                        .await?);
            if member.enabled != enabled || member.stopping || member.operation_id != Some(op.id) {
                let (org, id) = (turn.org, turn.id);
                let name = &member.service;
                store::gate(work.sql(), org, id, name, enabled, false, Some(op.id)).await?;
            }
        }
        Ok(())
    }
}
