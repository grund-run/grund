use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use crate::error::{CliError, CliResult, Code};

#[path = "release/bundle.rs"]
mod bundle;
#[path = "release/fetch.rs"]
mod fetch;
#[path = "release/manifest.rs"]
mod manifest;
#[path = "release/resolve.rs"]
mod resolve;
#[path = "release/verify.rs"]
mod verify;
#[path = "release/version.rs"]
mod version;

pub use fetch::fetch_pinned;
use fetch::{Limits, response, save_verified};
pub use manifest::checksums;
use verify::copy_verified;
pub use version::{Channel, Version};

const ORIGIN: &str = "https://git.kjuulh.io";
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_BINARY: u64 = 512 * 1024 * 1024;

pub struct Release {
    pub tag: String,
    source: Source,
    checksums: BTreeMap<String, String>,
}

enum Source {
    Registry(reqwest::Client),
    Bundle {
        dir: PathBuf,
        _unpacked: Option<tempfile::TempDir>,
    },
}

pub const BUNDLE_TAG: &str = "tag.txt";

pub fn offline() -> bool {
    if std::env::var("GRUND_OFFLINE").is_ok_and(|v| matches!(v.trim(), "1" | "true")) {
        return true;
    }
    crate::credentials::load().is_ok_and(|file| file.offline)
}

fn failure(message: impl Into<String>) -> CliError {
    CliError::new(Code::Unavailable, message)
}

impl Release {
    pub async fn obtain(
        bundle: Option<&Path>,
        version: Option<&str>,
        channel: Option<Channel>,
        installed: &str,
    ) -> CliResult<Self> {
        match bundle {
            Some(bundle) => Self::from_bundle(bundle, version),
            None => Self::resolve(version, channel, installed).await,
        }
    }

    pub fn bundle_dir(&self) -> Option<&Path> {
        match &self.source {
            Source::Bundle { dir, .. } => Some(dir),
            Source::Registry(_) => None,
        }
    }

    pub fn checksums(&self) -> &BTreeMap<String, String> {
        &self.checksums
    }

    pub async fn download(&self, name: &str, destination: &Path) -> CliResult<()> {
        let expected = self
            .checksums
            .get(name)
            .ok_or_else(|| failure(format!("release has no checksum for {name}")))?;
        let limit = if name.starts_with("grund-") {
            MAX_BINARY
        } else {
            MAX_METADATA
        };
        let client = match &self.source {
            Source::Registry(client) => client,
            Source::Bundle { dir, .. } => {
                return copy_verified(&dir.join(name), destination, expected, limit);
            }
        };
        let path = format!("/api/packages/grund/generic/grund/{}/{name}", self.tag);
        let limits = Limits {
            limit,
            broke_off: "release artifact transfer failed",
            too_large: "release artifact exceeds its size limit",
        };
        crate::telemetry::traced(fetch::span(&format!("{ORIGIN}{path}")), async {
            let response = response(client, &path).await?;
            save_verified(response, destination, expected, limits).await
        })
        .await
    }
}

pub fn binary_name() -> CliResult<String> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        _ => {
            return Err(CliError::usage(
                "this operating system has no supported release binary",
            ));
        }
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => {
            return Err(CliError::usage(
                "this architecture has no supported release binary",
            ));
        }
    };
    Ok(format!("grund-{os}-{arch}"))
}

pub fn client_name(release: &Release) -> CliResult<String> {
    let full = binary_name()?;
    let slim = full.replacen("grund-", "grund-cli-", 1);
    if cfg!(feature = "standalone") && release.checksums.contains_key(&slim) {
        Ok(slim)
    } else {
        Ok(full)
    }
}

#[cfg(test)]
#[path = "release/tests.rs"]
mod tests;
