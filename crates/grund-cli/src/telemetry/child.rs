use std::{
    ffi::OsStr,
    future::Future,
    io,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{ExitStatus, Output},
};

use tracing::{Instrument, Span, field::Empty};

pub fn span(program: &OsStr) -> Span {
    let name = Path::new(program)
        .file_name()
        .unwrap_or(program)
        .to_string_lossy()
        .into_owned();
    tracing::info_span!(
        "process",
        otel.name = %name,
        otel.kind = "client",
        process.executable.name = %name,
        process.exit.code = Empty,
        error.type = Empty,
        otel.status_code = Empty,
    )
}

pub(super) fn error_type(status: Option<ExitStatus>) -> Option<String> {
    match status {
        Some(status) if status.success() => None,
        Some(status) => Some(match (status.code(), status.signal()) {
            (Some(code), _) => format!("exit_{code}"),
            (None, Some(signal)) => format!("signal_{signal}"),
            (None, None) => "exit_unknown".to_owned(),
        }),
        None => Some("spawn".to_owned()),
    }
}

pub fn finished(span: &Span, status: Option<ExitStatus>) {
    if let Some(code) = status.and_then(|status| status.code()) {
        span.record("process.exit.code", code);
    }
    if let Some(error_type) = error_type(status) {
        span.record("error.type", error_type);
        span.record("otel.status_code", "error");
    }
}

pub fn propagate(command: &mut std::process::Command) {
    nospan::propagate(command);
}

pub fn exec(command: &mut std::process::Command) -> io::Error {
    nospan::exec(command)
}

pub fn propagate_tokio(command: &mut tokio::process::Command) {
    nospan::propagate(command.as_std_mut());
}

fn prepare(command: &mut tokio::process::Command) -> Span {
    let span = span(command.as_std().get_program());
    span.in_scope(|| propagate_tokio(command));
    span
}

async fn observe<T>(
    span: Span,
    work: impl Future<Output = io::Result<T>>,
    status: impl Fn(&T) -> ExitStatus,
) -> io::Result<T> {
    let result = work.instrument(span.clone()).await;
    finished(&span, result.as_ref().ok().map(status));
    result
}

fn observe_std<T>(
    command: &mut std::process::Command,
    work: impl FnOnce(&mut std::process::Command) -> io::Result<T>,
    status: impl Fn(&T) -> ExitStatus,
) -> io::Result<T> {
    let span = span(command.get_program());
    let _entered = span.enter();
    propagate(command);
    let result = work(command);
    finished(&span, result.as_ref().ok().map(status));
    result
}

pub async fn output(command: &mut tokio::process::Command) -> io::Result<Output> {
    let span = prepare(command);
    observe(span, command.output(), |output| output.status).await
}

pub async fn status(command: &mut tokio::process::Command) -> io::Result<ExitStatus> {
    let span = prepare(command);
    observe(span, command.status(), |status| *status).await
}

pub fn std_output(command: &mut std::process::Command) -> io::Result<Output> {
    observe_std(command, |command| command.output(), |output| output.status)
}

pub fn std_status(command: &mut std::process::Command) -> io::Result<ExitStatus> {
    observe_std(command, |command| command.status(), |status| *status)
}
