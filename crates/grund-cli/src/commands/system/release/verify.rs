use std::{
    io::{Read, Write},
    path::Path,
};

use sha2::{Digest, Sha256};

use super::failure;
use crate::error::CliResult;

pub(super) fn copy_verified(
    source: &Path,
    destination: &Path,
    expected: &str,
    limit: u64,
) -> CliResult<()> {
    let mut file = std::fs::File::open(source).map_err(|_| {
        failure(format!(
            "the bundle has no {}",
            source.file_name().unwrap_or_default().to_string_lossy()
        ))
    })?;
    let mut temporary = tempfile::NamedTempFile::new_in(
        destination
            .parent()
            .ok_or_else(|| failure("artifact destination has no parent"))?,
    )
    .map_err(|e| failure(format!("could not stage artifact: {e}")))?;
    let mut size = 0u64;
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| failure(format!("could not read the bundle: {e}")))?;
        if read == 0 {
            break;
        }
        size += read as u64;
        if size > limit {
            return Err(failure("bundled artifact exceeds its size limit"));
        }
        digest.update(&buffer[..read]);
        temporary
            .write_all(&buffer[..read])
            .map_err(|e| failure(format!("could not stage artifact: {e}")))?;
    }
    publish_verified(temporary, destination, expected, size, digest)
}

pub(super) fn publish_verified(
    temporary: tempfile::NamedTempFile,
    destination: &Path,
    expected: &str,
    size: u64,
    digest: Sha256,
) -> CliResult<()> {
    if size == 0 || format!("{:x}", digest.finalize()) != expected {
        return Err(failure(
            "artifact failed SHA-256 verification; the destination is unchanged",
        ));
    }
    temporary
        .as_file()
        .sync_all()
        .map_err(|e| failure(format!("could not sync artifact: {e}")))?;
    temporary
        .persist(destination)
        .map_err(|e| failure(format!("could not publish verified artifact: {e}")))?;
    Ok(())
}
