//! The `grund` client CLI (grund-docs design/cli.md): everything the
//! dashboard does, for people, scripts and coding agents, over the same
//! Connect API.
//!
//! - Every command prints protobuf JSON with `--output json` (`--json`),
//!   and fails with `grund.cli.v1.ErrorOutput` on stderr and an exit status
//!   per error code ([`error::Code`]).
//! - Nothing asks when nobody can answer: destructive commands need
//!   `--yes` then, and mutating ones take `--dry-run`.
//! - The CLI describes itself from the code that defines it: `grund
//!   describe` (the command tree from clap, the output shapes from the
//!   protobuf descriptors compiled into the binary), `grund schema`,
//!   `grund skill` (a SKILL.md for coding agents) and `grund mcp` (the same
//!   commands as MCP tools).
//!
//! The unified Linux binary adds operator commands (`serve`, `join`,
//! `agent`, …). The standalone client builds without those dependencies.
#![forbid(unsafe_code)]

pub mod api;
pub mod attended;
pub mod commands;
pub mod context;
pub mod credentials;
pub mod describe;
pub mod error;
pub mod help;
pub mod mcp;
pub mod meta;
pub mod output;
pub mod progress;
pub mod schema;
pub mod skill;
pub mod telemetry;
mod usage;

pub use commands::Command;
use context::Ctx;
pub use usage::usage_error;

/// The release tag supplied by `GRUND_VERSION`, or the crate version for local builds.
pub const VERSION: &str = env!("GRUND_VERSION");

/// The version and revision the binary reports, such as `grund v0.0.0-alpha.1 (abc1234)`.
pub fn client_name(revision: &str) -> String {
    let short: String = revision.chars().take(12).collect();
    format!("grund {} ({short})", VERSION)
}

/// Runs a client command and returns the process's exit status. `root` is
/// the whole `grund` command, for `describe`, `skill` and `mcp`. A failure
/// is recorded on the invocation's span.
pub async fn run(
    command: Command,
    root: clap::Command,
    revision: &'static str,
    telemetry: &telemetry::Telemetry,
) -> i32 {
    let ctx = Ctx::new(command.global().clone());
    let format = ctx.format;
    match commands::execute(command, &ctx, &root, revision).await {
        Ok(Some(output)) => {
            output::print(&output, format);
            output.status
        }
        Ok(None) => 0,
        Err(error) => {
            telemetry::failed(telemetry, &error);
            output::print_error(&error, format);
            error.code.exit_status()
        }
    }
}

/// The client commands, for a parser of their own (`grund mcp` parses each
/// tool call with it).
#[derive(clap::Parser, Debug)]
#[command(
    name = "grund",
    version = VERSION,
    about = "Deploy and run apps on machines you own.",
    disable_help_subcommand = true,
    args = context::Global::target_arguments()
)]
pub struct Standalone {
    #[command(subcommand)]
    pub command: Command,
}

impl Standalone {
    /// The client command tree, with grouped help.
    pub fn root() -> clap::Command {
        help::with_grouped_help(<Self as clap::CommandFactory>::command())
    }

    /// Parses `args` as `grund` does, with grouped help.
    pub fn parse_args(args: &[String]) -> Result<Self, clap::Error> {
        let matches = Self::root().try_get_matches_from(args)?;
        <Self as clap::FromArgMatches>::from_arg_matches(&matches)
    }

    /// [`Standalone::parse_args`], recording the command on the
    /// invocation's span.
    pub fn parse_traced(
        args: &[String],
        telemetry: &telemetry::Telemetry,
    ) -> Result<Self, clap::Error> {
        let mut root = Self::root();
        let matches = root.try_get_matches_from_mut(args)?;
        telemetry::record(telemetry, &root, &matches);
        <Self as clap::FromArgMatches>::from_arg_matches(&matches)
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
