use super::{
    Channel, Release, Source, Version, checksums, failure,
    fetch::{bytes, client},
    manifest::{Advertisement, select},
    offline,
};
use crate::error::{CliError, CliResult, Code};

const MAX_PAGES: u32 = 1000;

impl Release {
    pub async fn resolve(
        version: Option<&str>,
        channel: Option<Channel>,
        installed: &str,
    ) -> CliResult<Self> {
        if offline() {
            return Err(CliError::new(
                Code::Unavailable,
                "this computer is offline: grund fetches no release",
            )
            .hint("pass --from-bundle FILE (made with grund bundle create), or set offline: false in the config"));
        }
        let client = client()?;
        let tag = match version {
            Some(tag) => pinned(&client, tag).await?,
            None => latest(&client, channel, installed).await?,
        };
        let body = bytes(
            &client,
            &format!("/api/packages/grund/generic/grund/{tag}/SHA256SUMS"),
        )
        .await?;
        let manifest =
            std::str::from_utf8(&body).map_err(|_| failure("SHA256SUMS is not UTF-8"))?;
        Ok(Self {
            tag,
            source: Source::Registry(client),
            checksums: checksums(manifest)?,
        })
    }
}

async fn pinned(client: &reqwest::Client, tag: &str) -> CliResult<String> {
    Version::parse(tag)?;
    let body = bytes(
        client,
        &format!("/api/v1/repos/grund/grund/releases/tags/{tag}"),
    )
    .await?;
    let release: Advertisement = serde_json::from_slice(&body)
        .map_err(|_| failure("invalid public release advertisement"))?;
    if release.draft || release.tag_name != tag {
        return Err(failure("requested release is not publicly advertised"));
    }
    Ok(tag.to_owned())
}

async fn latest(
    client: &reqwest::Client,
    channel: Option<Channel>,
    installed: &str,
) -> CliResult<String> {
    let channel = channel
        .or_else(|| Version::parse(installed).ok().map(|v| v.channel()))
        .ok_or_else(|| {
            CliError::usage("development builds require an explicit --version or --channel")
        })?;
    let mut best: Option<(Version, String)> = None;
    for page in 1..=MAX_PAGES {
        let body = bytes(
            client,
            &format!("/api/v1/repos/grund/grund/releases?limit=100&page={page}"),
        )
        .await?;
        let releases: Vec<Advertisement> =
            serde_json::from_slice(&body).map_err(|_| failure("invalid public release list"))?;
        let finished = releases.is_empty();
        if let Some(tag) = select(releases, channel) {
            let version = Version::parse(&tag)?;
            if best.as_ref().is_none_or(|(old, _)| version > *old) {
                best = Some((version, tag));
            }
        }
        if finished {
            return best.map(|(_, tag)| tag).ok_or_else(|| {
                CliError::new(
                    Code::NotFound,
                    "no published release exists in this channel; alpha requires --channel alpha",
                )
            });
        }
    }
    Err(failure(
        "public release pagination exceeded 1000 pages; use --version",
    ))
}
