use super::*;

mod children;
mod fail;
mod finish;
mod gates;
mod operation;
mod progress;
mod readiness;
mod recovery;
mod release;
mod replicas;
mod rest;
mod start;
mod stop;
mod turn;
mod worker;

pub use worker::Worker;
#[cfg(test)]
use worker::{LEASE_SECONDS, Leases};

#[cfg(test)]
mod bench;
#[cfg(test)]
mod bench_report;
#[cfg(test)]
mod failover_tests;
#[cfg(test)]
mod fixture_apps;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod lock_support;
#[cfg(test)]
mod rest_tests;
#[cfg(test)]
mod test_state;
#[cfg(test)]
mod turn_tests;

pub(super) struct Turn<'s> {
    pub org: Uuid,
    pub id: Uuid,
    pub stack: &'s Stack,
    pub now: DateTime<Utc>,
}

fn operation_status(op: &Operation) -> Status {
    if op.compensating || op.kind == Kind::Rollback {
        Status::RollingBack
    } else {
        Status::Deploying
    }
}

fn execution_release(op: &Operation, name: &str, service: &Service) -> u32 {
    op.releases
        .get(name)
        .copied()
        .unwrap_or(service.release.number)
}

fn retained(stack: &Stack, name: &str) -> Option<Service> {
    retained_service(&stack.revisions, name).cloned()
}

fn advance(op: &Operation, machine_id: Option<Uuid>) -> Command {
    Command::Advance {
        operation: op.clone(),
        status: operation_status(op),
        machine_id,
        failure: op.failure.clone(),
    }
}
