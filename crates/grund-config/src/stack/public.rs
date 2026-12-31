use std::collections::BTreeSet;

use super::{Definition, refuse};
use crate::app::spec::{AppSpec, Protocol, SpecError};

impl Definition {
    pub(super) fn validate_targets(&self) -> Result<(), SpecError> {
        let mut public_services = BTreeSet::new();
        for (index, public) in self.public.iter().enumerate() {
            let field = format!("stack.public[{index}]");
            let Some(service) = self.services.get(&public.service) else {
                return refuse(format!("{field}.service"), "name a declared service");
            };
            if !public_services.insert(&public.service) {
                return refuse(
                    format!("{field}.service"),
                    "select each service only once; each app supports one public port",
                );
            }
            if service.template.is_some() && public.port.is_empty() {
                return refuse(format!("{field}.port"), "name an HTTP or h2c port");
            }
        }
        super::hosts::validate(&self.public)?;
        Ok(())
    }

    pub(super) fn validate_public(&self, service: &str, spec: &AppSpec) -> Result<(), SpecError> {
        for (index, public) in self.public.iter().enumerate() {
            if public.service == service
                && !spec.ports.iter().any(|port| {
                    port.name == public.port
                        && matches!(port.protocol, Protocol::Http | Protocol::H2c)
                })
            {
                return refuse(
                    format!("stack.public[{index}].port"),
                    "select a declared HTTP or h2c port",
                );
            }
        }
        Ok(())
    }
}
