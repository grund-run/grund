use std::io::Read;
use std::path::Path;

use crate::error::{CliError, CliResult, Code};

const MAX_FILE_BYTES: u64 = grund_config::stack::MAX_FILE_BYTES as u64;

pub(super) fn read(path: &Path) -> CliResult<String> {
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(CliError::usage("stack file exceeds 1 MiB").field(path.display().to_string()));
    }
    Ok(text)
}

pub(super) fn secret_targets(path: &Path, text: &str) -> CliResult<Vec<String>> {
    grund_config::stack::launch::secret_targets(text).map_err(|error| {
        CliError::new(Code::Invalid, format!("{}: {error}", path.display()))
            .field(error.path.clone())
    })
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
