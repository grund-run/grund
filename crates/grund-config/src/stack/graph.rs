use std::collections::BTreeSet;

use super::{Definition, refuse};
use crate::app::spec::SpecError;

impl Definition {
    pub(super) fn require_acyclic(&self) -> Result<(), SpecError> {
        let mut ready = BTreeSet::new();
        loop {
            let previous = ready.len();
            for (service_name, service) in &self.services {
                if service
                    .depends_on
                    .iter()
                    .all(|dependency| ready.contains(dependency))
                {
                    ready.insert(service_name.clone());
                }
            }
            if ready.len() == self.services.len() {
                break;
            }
            if ready.len() == previous {
                return refuse("stack.services", "dependency graph contains a cycle");
            }
        }
        Ok(())
    }
}
