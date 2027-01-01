use std::{process::Stdio, time::Duration};

use tokio::{io::AsyncWriteExt, process::Command};
use tracing::Instrument;

use super::{failed, io};
use crate::{error::CliResult, telemetry};

pub(crate) async fn run(command: &mut Command, operation: &str) -> CliResult<Vec<u8>> {
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let result = tokio::time::timeout(Duration::from_secs(1800), telemetry::output(command))
        .await
        .map_err(|_| failed(format!("{operation} exceeded its 30-minute deadline")))?
        .map_err(|_| failed(format!("could not execute {operation}")))?;
    if !result.status.success() {
        return Err(failed(format!(
            "{operation} failed ({}); inspect local service/container logs",
            result.status
        )));
    }
    Ok(result.stdout)
}

pub(super) async fn probe(command: &mut Command) -> Option<Vec<u8>> {
    command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(30), telemetry::output(command))
        .await
        .ok()?
        .ok()
        .filter(|out| out.status.success())
        .map(|out| out.stdout)
}

pub(super) async fn input(
    command: &mut Command,
    bytes: &[u8],
    operation: &str,
) -> CliResult<Vec<u8>> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let span = telemetry::process_span(command.as_std().get_program());
    span.in_scope(|| telemetry::propagate_tokio(command));
    let mut child = command.spawn().map_err(|_| {
        telemetry::process_finished(&span, None);
        failed(format!("could not execute {operation}"))
    })?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| failed("could not open local command input"))?;
    let written = async move {
        stdin.write_all(bytes).await.map_err(io)?;
        drop(stdin);
        let output = child.wait_with_output().await.map_err(io)?;
        telemetry::process_finished(&tracing::Span::current(), Some(output.status));
        if !output.status.success() {
            return Err(failed(format!(
                "{operation} failed ({}); rerun with --verbose for the operation name",
                output.status
            )));
        }
        Ok(output.stdout)
    };
    tokio::time::timeout(Duration::from_secs(1800), written.instrument(span))
        .await
        .map_err(|_| failed(format!("{operation} exceeded its deadline")))?
}
