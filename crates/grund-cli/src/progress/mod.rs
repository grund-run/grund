//! Shared, human-friendly progress for local installation and maintenance.

mod step;

use crate::{context::Ctx, error::CliError, output::Format};

/// Progress uses stderr; callers retain their single regular stdout result.
pub struct Progress {
    enabled: bool,
    animated: bool,
    color: bool,
    verbose: bool,
}

impl Progress {
    /// Animate only an attended text terminal, respecting `NO_COLOR`.
    pub fn new(ctx: &Ctx, yes: bool, verbose: bool) -> Self {
        Self::configured(ctx, yes, verbose, std::env::var_os("NO_COLOR").is_some())
    }

    fn configured(ctx: &Ctx, yes: bool, verbose: bool, no_color: bool) -> Self {
        let enabled = ctx.format == Format::Text;
        let animated = enabled && ctx.interactive && !yes;
        Self {
            enabled,
            animated,
            color: animated && !no_color,
            verbose,
        }
    }

    /// Keep structured errors exact, but hide technical text unless verbose.
    /// Specific recovery hints and stable error codes are always retained.
    pub fn failure(&self, mut error: CliError, label: &str, fix: &str) -> CliError {
        if self.enabled && !self.verbose {
            error.message = format!("{label} failed");
            error.reason.clear();
            if error.hint.is_empty() {
                error.hint = fix.to_owned();
            }
        }
        error
    }

    /// Render a final summary for `Output::with_text`, never print it separately.
    /// Values, including an owner setup link, occur only once in this result.
    pub fn summary(&self, title: &str, fields: &[(&str, &str)]) -> String {
        if !self.enabled {
            return String::new();
        }
        let mut lines = vec![title.to_owned()];
        for (label, value) in fields {
            lines.push(format!("{label}: {value}"));
        }
        if !self.animated {
            return format!("{}\n", lines.join("\n"));
        }
        let width = lines
            .iter()
            .flat_map(|line| line.lines())
            .map(|line| line.chars().count())
            .max()
            .unwrap_or(0);
        let mut text = format!("┌{}┐\n", "─".repeat(width + 2));
        for line in lines.iter().flat_map(|line| line.lines()) {
            text.push_str(&format!(
                "│ {line}{} │\n",
                " ".repeat(width - line.chars().count())
            ));
        }
        text.push_str(&format!("└{}┘\n", "─".repeat(width + 2)));
        text
    }
}

#[cfg(test)]
mod tests;
