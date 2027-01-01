//! OpenTelemetry for the CLI, through nospan: each invocation is one span
//! (a child of `TRACEPARENT` when set), and the `tracing` spans below it
//! cover RPCs, progress steps and child processes. Off, with no thread, no
//! socket and no subscriber, unless `OTEL_EXPORTER_OTLP_ENDPOINT` (or the
//! traces endpoint) is set. What it records is in the README's Telemetry
//! section.

mod child;
#[cfg(test)]
mod tests;

pub use child::{
    exec, finished as process_finished, output, propagate, propagate_tokio, span as process_span,
    status, std_output, std_status,
};
pub use nospan::Telemetry;

use std::future::Future;

use tracing::{Instrument, Span};

use crate::error::{CliError, CliResult};

/// Starts telemetry for this invocation from the environment. Flags are
/// recorded by name alone: none is allowlisted, as even `--output` is a
/// file path for `bundle create`.
pub fn start() -> Telemetry {
    let telemetry = nospan::init(nospan::Config::new("grund", crate::VERSION));
    if let Some(layer) = telemetry.layer() {
        use tracing_subscriber::{Layer, filter::Targets, layer::SubscriberExt};
        let ours = Targets::new().with_target("grund_cli", tracing::Level::INFO);
        let subscriber = tracing_subscriber::registry().with(layer.with_filter(ours));
        let _ = tracing::subscriber::set_global_default(subscriber);
    }
    telemetry
}

/// Records the command path and the names of the flags set, as clap
/// matched them with `root` (after `try_get_matches_from_mut`).
pub fn record(telemetry: &Telemetry, root: &clap::Command, matches: &clap::ArgMatches) {
    if telemetry.is_enabled() {
        telemetry.record_matches(root, matches);
    }
}

/// Prints a refusal clap kept for itself and exits as `clap::Error::exit`
/// does, with the span ended first.
pub fn clap_exit(telemetry: Telemetry, error: &clap::Error) -> ! {
    let _ = error.print();
    telemetry.exit(error.exit_code())
}

/// Records why the command failed: the error code as `error.type`, and the
/// message, scrubbed by nospan, as the span status.
pub fn failed(telemetry: &Telemetry, error: &CliError) {
    telemetry.set_error_type(error.code.as_str());
    telemetry.fail(&error.message);
}

/// Runs `work` in `span`, marking the span failed with the error's stable
/// code. The span must declare `error.type` and `otel.status_code`.
pub async fn traced<T>(span: Span, work: impl Future<Output = CliResult<T>>) -> CliResult<T> {
    let result = work.instrument(span.clone()).await;
    if let Err(error) = &result {
        span.record("error.type", error.code.as_str());
        span.record("otel.status_code", "error");
    }
    result
}
