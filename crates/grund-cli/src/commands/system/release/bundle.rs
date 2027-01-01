use std::path::Path;

use super::{BUNDLE_TAG, Release, Source, Version, checksums, failure};
use crate::error::{CliError, CliResult, Code};

impl Release {
    pub fn from_bundle(bundle: &Path, version: Option<&str>) -> CliResult<Self> {
        let (dir, unpacked) = if bundle.is_dir() {
            (bundle.to_path_buf(), None)
        } else {
            let unpacked = tempfile::Builder::new()
                .prefix("grund-bundle-")
                .tempdir()
                .map_err(|e| failure(format!("could not unpack the bundle: {e}")))?;
            let status = crate::telemetry::std_status(
                std::process::Command::new("tar")
                    .arg("-xf")
                    .arg(bundle)
                    .arg("-C")
                    .arg(unpacked.path())
                    .arg("--no-same-owner")
                    .stdin(std::process::Stdio::null()),
            )
            .map_err(|e| failure(format!("could not run tar: {e}")))?;
            if !status.success() {
                return Err(CliError::usage(format!(
                    "{} is not a grund bundle (tar refused it)",
                    bundle.display()
                ))
                .field("from-bundle"));
            }
            (unpacked.path().to_path_buf(), Some(unpacked))
        };
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name)).map_err(|_| {
                CliError::usage(format!(
                    "{} has no {name}; it is not a grund bundle",
                    bundle.display()
                ))
                .field("from-bundle")
            })
        };
        let tag = read(BUNDLE_TAG)?.trim().to_string();
        Version::parse(&tag)?;
        if let Some(version) = version.filter(|v| *v != tag) {
            return Err(CliError::new(
                Code::Conflict,
                format!("the bundle holds {tag}, not {version}"),
            )
            .field("version"));
        }
        let checksums = checksums(&read("SHA256SUMS")?)?;
        Ok(Self {
            tag,
            source: Source::Bundle {
                dir,
                _unpacked: unpacked,
            },
            checksums,
        })
    }
}
