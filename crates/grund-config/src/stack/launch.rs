//! What a client needs from a stack file before deploying it, read leniently.
//!
//! The instance validates a stack file with [`super::parse`] when it previews
//! or deploys it, and that verdict is the only one. A client built from an
//! older release must not refuse fields its instance added since (template
//! settings, service fields), so it reads only the names of the secrets a
//! first deployment prompts for and ignores every other field.

use indexmap::IndexMap;
use serde::Deserialize;

use crate::yaml::{self, YamlError};

#[derive(Deserialize)]
struct File {
    stack: Option<Stack>,
}

#[derive(Deserialize)]
struct Stack {
    #[serde(default)]
    services: IndexMap<String, Service>,
}

#[derive(Deserialize)]
struct Service {
    #[serde(default)]
    secrets: IndexMap<String, String>,
}

/// Each service's launch secret names as `SERVICE/NAME`, once each, in file order.
/// Unknown fields are ignored; a file without a stack has none.
pub fn secret_targets(text: &str) -> Result<Vec<String>, YamlError> {
    let file: File = yaml::from_str(text)?;
    let mut targets = Vec::new();
    for (service, definition) in file.stack.map(|s| s.services).unwrap_or_default() {
        for name in definition.secrets.values() {
            let target = format!("{service}/{name}");
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

#[cfg(test)]
#[path = "launch_tests.rs"]
mod tests;
