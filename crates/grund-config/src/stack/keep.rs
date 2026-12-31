//! What a declarative release does with the services its file omits
//! (grund-docs design/declarative-stacks.md §5): a service whose current
//! definition says `prune: false` is kept as it is, and every other omitted
//! service is removed.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::app::spec::SpecError;

#[cfg(test)]
mod tests;

/// The file a release deploys and the services it removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The release's file, verbatim, or with the kept services added.
    pub yaml: String,
    /// The current services the file omits and does not keep.
    pub removed: Vec<String>,
    /// The current services the file omits and keeps (`prune: false`).
    pub kept: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct File {
    stack: Body,
}

#[derive(Deserialize, Serialize)]
struct Body {
    #[serde(flatten)]
    rest: IndexMap<String, Value>,
    services: IndexMap<String, Value>,
}

fn read(text: &str) -> Result<File, SpecError> {
    crate::yaml::from_str(text).map_err(|error| SpecError {
        field: "stack".into(),
        problem: error.problem(),
    })
}

/// Plans releasing `next` over the stack whose file is `current`.
pub fn plan(current: &str, next: &str) -> Result<Plan, SpecError> {
    let before = super::parse(current)?;
    let after = super::parse(next)?;
    let omitted = before
        .services
        .iter()
        .filter(|(name, _)| !after.services.contains_key(*name));
    let (kept, removed): (Vec<_>, Vec<_>) =
        omitted.partition(|(_, service)| service.prune == Some(false));
    let kept: Vec<String> = kept.into_iter().map(|(name, _)| name.clone()).collect();
    let removed = removed.into_iter().map(|(name, _)| name.clone()).collect();
    if kept.is_empty() {
        return Ok(Plan {
            yaml: next.to_owned(),
            removed,
            kept,
        });
    }
    let mut file = read(next)?;
    let mut old = read(current)?;
    for name in &kept {
        if let Some(service) = old.stack.services.shift_remove(name) {
            file.stack.services.insert(name.clone(), service);
        }
    }
    let yaml = crate::yaml::to_string(&file);
    super::parse(&yaml)?;
    Ok(Plan {
        yaml,
        removed,
        kept,
    })
}
