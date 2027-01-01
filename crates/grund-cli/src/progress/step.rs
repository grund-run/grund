use std::{
    future::Future,
    io::Write,
    time::{Duration, Instant},
};

use indicatif::{ProgressBar, ProgressStyle};

use super::Progress;
use crate::{
    error::{CliError, CliResult},
    telemetry,
};

impl Progress {
    pub async fn step<T>(
        &self,
        label: &str,
        fix: &str,
        future: impl Future<Output = CliResult<T>>,
    ) -> CliResult<T> {
        self.step_to(label, fix, future, &mut std::io::stderr())
            .await
    }

    pub(super) async fn step_to<T>(
        &self,
        label: &str,
        fix: &str,
        future: impl Future<Output = CliResult<T>>,
        diagnostics: &mut impl Write,
    ) -> CliResult<T> {
        let started = Instant::now();
        let spinner = self.animated.then(|| spinner(label));
        let span = tracing::info_span!(
            "step",
            otel.name = %label,
            error.type = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let result = telemetry::traced(span, future).await.map_err(|mut error| {
            if self.enabled && error.hint.is_empty() {
                error.hint = fix.to_owned();
            }
            error
        });
        if self.enabled {
            let line = self.line(label, started, result.is_ok());
            if let Some(spinner) = spinner {
                spinner.set_style(
                    ProgressStyle::with_template("{msg}")
                        .expect("the static completion template is valid"),
                );
                spinner.finish_with_message(line);
            } else {
                let _ = writeln!(diagnostics, "{line}");
            }
            if let Err(error) = &result {
                self.explain(error, diagnostics);
            }
            let _ = diagnostics.flush();
        }
        result
    }

    fn line(&self, label: &str, started: Instant, ok: bool) -> String {
        let elapsed = started.elapsed().as_secs_f32();
        let (symbol, suffix, color) = if ok {
            (if self.animated { "✓" } else { "OK" }, "", "32")
        } else {
            (if self.animated { "✗" } else { "FAIL" }, ": failed", "31")
        };
        let symbol = if self.color {
            format!("\x1b[{color}m{symbol}\x1b[0m")
        } else {
            symbol.to_owned()
        };
        format!("{symbol} {label}{suffix} ({elapsed:.1}s)")
    }

    fn explain(&self, error: &CliError, diagnostics: &mut impl Write) {
        if !error.hint.is_empty() {
            let _ = writeln!(diagnostics, "Fix: {}", error.hint);
        }
        if self.verbose {
            let _ = writeln!(diagnostics, "Details: {}", error.message);
        }
    }
}

fn spinner(label: &str) -> ProgressBar {
    let bar = ProgressBar::new_spinner();
    bar.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner} {msg}")
            .expect("the static progress template is valid")
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]),
    );
    bar.set_message(label.to_owned());
    bar.enable_steady_tick(Duration::from_millis(100));
    bar
}
