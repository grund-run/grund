//! grund's domain: what an account, an organisation and (later) an app,
//! a machine and a release are, and the pure decisions about them.
//!
//! Nothing in this crate does I/O or reads a clock. Aggregates fold events
//! (`mire::Aggregate::apply`), commands decide (`mire::Command::handle`), and
//! timestamps arrive as fields. The orchestrator and the agent will share
//! these types, which is why they live apart from the server.

pub mod account;
pub mod agent_updates;
pub mod app;
pub mod approval;
pub mod custom_domain;
pub mod doctor;
pub mod domain_coverage;
pub mod machine;

pub mod organisation;
pub mod removal;
pub mod run;
pub mod stack;
pub mod volume;

#[cfg(test)]
#[derive(Default)]
struct Scenario<A> {
    state: A,
    event_count: usize,
}

#[cfg(test)]
impl<A: mire::Aggregate> Scenario<A> {
    fn decide<C: mire::Command<Aggregate = A>>(&mut self, command: C) -> Result<(), C::Error> {
        for event in command.handle(&self.state)? {
            self.state.apply(&event);
            self.event_count += 1;
        }
        Ok(())
    }
}
