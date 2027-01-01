//! The instance's Connect API over HTTP, with Connect's JSON codec: every
//! request and answer is protobuf JSON, so what the CLI prints with
//! `--output json` is what the instance sent.

mod refusal;
mod span;

use std::time::Duration;

use serde_json::Value;

use crate::{
    error::{CliError, CliResult, Code},
    telemetry,
};
pub use refusal::refusal;
use refusal::root_cause;

/// Where Linux and macOS keep their trusted certificate authorities.
pub const SYSTEM_ROOTS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// A client for one instance, with one credential or none.
#[derive(Clone)]
pub struct Api {
    http: reqwest::Client,
    origin: String,
    credential: Option<String>,
}

impl Api {
    /// A client for `origin` (already normalised), presenting `credential`
    /// as `Authorization: Bearer` when given.
    pub fn new(origin: &str, credential: Option<String>) -> CliResult<Self> {
        grund_crypto::install_default();
        let builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("grund-cli/", env!("CARGO_PKG_VERSION")));
        let system = std::env::var_os("SSL_CERT_FILE").is_some()
            || SYSTEM_ROOTS
                .iter()
                .any(|path| std::fs::metadata(path).is_ok_and(|m| m.len() > 0));
        let builder = if system {
            builder
        } else {
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = grund_crypto::client_config(roots)
                .map_err(|e| CliError::new(Code::Failed, format!("TLS setup: {e:#}")))?;
            builder.use_preconfigured_tls(config)
        };
        let http = builder
            .build()
            .map_err(|e| CliError::new(Code::Failed, format!("HTTP client: {e}")))?;
        Ok(Api {
            http,
            origin: origin.to_string(),
            credential,
        })
    }

    /// The instance's origin.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The build the instance reports at `/health/ready`, ready or not.
    pub async fn revision(&self) -> CliResult<String> {
        telemetry::traced(span::readiness(), self.read_revision()).await
    }

    async fn read_revision(&self) -> CliResult<String> {
        let unavailable = |e: String| {
            CliError::new(
                Code::Unavailable,
                format!("cannot read {}/health/ready: {e}", self.origin),
            )
        };
        let response = self
            .http
            .get(format!("{}/health/ready", self.origin))
            .send()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        let body: Value = response
            .json()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        body["revision"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| unavailable("no revision in the answer".into()))
    }

    /// Calls `rpc` (`package.Service/Method`) with a protobuf JSON request,
    /// in a span of its own.
    pub async fn call(&self, rpc: &str, request: Value) -> CliResult<Value> {
        telemetry::traced(span::rpc(rpc), self.send(rpc, request)).await
    }

    async fn send(&self, rpc: &str, request: Value) -> CliResult<Value> {
        let mut builder = self
            .http
            .post(format!("{}/{rpc}", self.origin))
            .header("Content-Type", "application/json")
            .header("Connect-Protocol-Version", "1")
            .header("Connect-Timeout-Ms", "55000")
            .body(request.to_string());
        if let Some(credential) = &self.credential {
            builder = builder.bearer_auth(credential);
        }
        let response = builder.send().await.map_err(|e| {
            CliError::new(
                Code::Unavailable,
                format!("could not reach {}: {}", self.origin, root_cause(&e)),
            )
            .hint("check the address (GRUND_INSTANCE) and the network")
            .with_rpc(rpc)
        })?;
        let status = response.status();
        span::status(status.as_u16());
        let bytes = response.bytes().await.map_err(|e| {
            CliError::new(Code::Unavailable, format!("the answer broke off: {e}")).with_rpc(rpc)
        })?;
        if status.is_success() {
            if bytes.is_empty() {
                return Ok(Value::Object(Default::default()));
            }
            return serde_json::from_slice(&bytes).map_err(|_| {
                CliError::new(
                    Code::Failed,
                    format!("{} answered something that is not JSON", self.origin),
                )
                .hint("is this the address of a grund instance?")
                .with_rpc(rpc)
            });
        }
        Err(refusal(rpc, status.as_u16(), &bytes))
    }
}

#[cfg(test)]
mod tests;
