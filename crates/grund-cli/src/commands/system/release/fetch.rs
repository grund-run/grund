use std::{io::Write, path::Path, time::Duration};

use sha2::{Digest, Sha256};
use tracing::{Span, field::Empty};

use super::{MAX_BINARY, MAX_METADATA, ORIGIN, failure, verify::publish_verified};
use crate::{error::CliResult, telemetry};

pub(super) fn client() -> CliResult<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .user_agent("grund-release-client")
        .build()
        .map_err(|_| failure("could not initialize the public release client"))
}

pub(super) fn span(url: &str) -> Span {
    tracing::info_span!(
        "download",
        otel.name = "GET",
        otel.kind = "client",
        http.request.method = "GET",
        url.full = %url,
        http.response.status_code = Empty,
        error.type = Empty,
        otel.status_code = Empty,
    )
}

fn answered(response: &reqwest::Response) {
    Span::current().record("http.response.status_code", response.status().as_u16());
}

pub(super) async fn response(client: &reqwest::Client, path: &str) -> CliResult<reqwest::Response> {
    let response = client
        .get(format!("{ORIGIN}{path}"))
        .send()
        .await
        .map_err(|_| failure("public release request failed or exceeded its deadline"))?;
    answered(&response);
    if !response.status().is_success() {
        return Err(failure(format!(
            "public release request returned HTTP {}",
            response.status()
        )));
    }
    Ok(response)
}

pub(super) async fn bytes(client: &reqwest::Client, path: &str) -> CliResult<Vec<u8>> {
    telemetry::traced(span(&format!("{ORIGIN}{path}")), async {
        let mut response = response(client, path).await?;
        let mut result = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| failure("public metadata transfer failed"))?
        {
            if result.len() as u64 + chunk.len() as u64 > MAX_METADATA {
                return Err(failure("public release metadata exceeds 1 MiB"));
            }
            result.extend_from_slice(&chunk);
        }
        Ok(result)
    })
    .await
}

pub(super) struct Limits<'a> {
    pub limit: u64,
    pub broke_off: &'a str,
    pub too_large: &'a str,
}

pub(super) async fn save_verified(
    mut response: reqwest::Response,
    destination: &Path,
    expected: &str,
    limits: Limits<'_>,
) -> CliResult<()> {
    let mut temporary = tempfile::NamedTempFile::new_in(
        destination
            .parent()
            .ok_or_else(|| failure("artifact destination has no parent"))?,
    )
    .map_err(|e| failure(format!("could not stage artifact: {e}")))?;
    let mut size = 0u64;
    let mut digest = Sha256::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| failure(limits.broke_off))?
    {
        size += chunk.len() as u64;
        if size > limits.limit {
            return Err(failure(limits.too_large));
        }
        digest.update(&chunk);
        temporary
            .write_all(&chunk)
            .map_err(|e| failure(format!("could not stage artifact: {e}")))?;
    }
    publish_verified(temporary, destination, expected, size, digest)
}

pub async fn fetch_pinned(url: &str, sha256: &str, destination: &Path) -> CliResult<()> {
    telemetry::traced(span(url), async {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::limited(5))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(600))
            .user_agent("grund-release-client")
            .build()
            .map_err(|_| failure("could not initialize the download client"))?;
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|_| failure(format!("could not download {url}")))?;
        answered(&response);
        if !response.status().is_success() {
            return Err(failure(format!(
                "{url} answered HTTP {}",
                response.status()
            )));
        }
        let broke_off = format!("the download of {url} failed");
        let limits = Limits {
            limit: MAX_BINARY,
            broke_off: &broke_off,
            too_large: "the download exceeds its size limit",
        };
        save_verified(response, destination, sha256, limits).await
    })
    .await
}
