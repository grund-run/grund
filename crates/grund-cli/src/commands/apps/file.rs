//! Reading an app file for `grund app deploy`. The instance validates the
//! file when it previews or deploys it; the CLI reads only which apps it
//! declares, leniently, so a CLI older than its instance sends fields the
//! instance added since.

use std::{io::Read, path::Path};

use crate::error::{CliError, CliResult, Code};

const MAX_APP_BYTES: usize = grund_config::app::file::MAX_FILE_BYTES;

pub(super) fn read(path: &Path) -> CliResult<String> {
    let cannot = |e: std::io::Error| {
        CliError::usage(format!("cannot read {}: {e}", path.display()))
            .field("file")
            .hint("give the file with -f, or deploy from flags with --image")
    };
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(cannot)?
        .take(grund_config::stack::MAX_FILE_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(cannot)?;
    if text.len() > grund_config::stack::MAX_FILE_BYTES {
        return Err(too_large(path));
    }
    Ok(text)
}

/// The apps to deploy: the one named, or every app the file declares.
pub(super) fn targets(path: &Path, text: &str, app: Option<&str>) -> CliResult<Vec<String>> {
    let invalid = |field: &str, problem: &str| {
        CliError::new(Code::Invalid, format!("{}: {problem}", path.display())).field(field)
    };
    let launch = grund_config::app::launch::read(text).map_err(|error| {
        let field = if error.path.is_empty() {
            "file"
        } else {
            error.path.as_str()
        };
        invalid(field, &error.problem())
    })?;
    if launch.stack {
        return Err(invalid(
            "stack",
            "this file declares a stack; use grund stack deploy",
        ));
    }
    if text.len() > MAX_APP_BYTES {
        return Err(too_large(path));
    }
    match app {
        Some(app) => Ok(vec![app.to_string()]),
        None if launch.apps.is_empty() => Err(invalid("apps", "the file declares no apps")),
        None => Ok(launch.apps),
    }
}

fn too_large(path: &Path) -> CliError {
    CliError::usage("app file exceeds 64 KiB").field(path.display().to_string())
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
