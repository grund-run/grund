//! What a client needs from an app file before deploying it, read leniently.
//!
//! The instance validates an app file with [`super::file::parse_app`] when it
//! previews or deploys it, and that verdict is the only one. A client built
//! from an older release must not refuse fields its instance added since, so
//! it reads only which apps the file declares and whether it is a stack file,
//! and ignores every other field.

use indexmap::IndexMap;
use serde::{Deserialize, de::IgnoredAny};

use crate::yaml::{self, YamlError};

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    apps: Option<IndexMap<String, IgnoredAny>>,
    #[serde(default)]
    stack: Option<IgnoredAny>,
}

/// The apps a file declares, by name in file order, and whether it
/// declares a stack instead.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Launch {
    pub apps: Vec<String>,
    pub stack: bool,
}

/// Reads the names a file declares. Unknown fields and every value under an
/// app are ignored; only YAML that does not parse, or a top level that is not
/// a mapping, is refused.
pub fn read(text: &str) -> Result<Launch, YamlError> {
    let file: File = yaml::from_str(text)?;
    Ok(Launch {
        apps: file.apps.unwrap_or_default().into_keys().collect(),
        stack: file.stack.is_some(),
    })
}

#[cfg(test)]
#[path = "launch_tests.rs"]
mod tests;
