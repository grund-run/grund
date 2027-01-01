use clap::FromArgMatches;

use super::{Cli, command};

pub(crate) struct Invocation {
    root: clap::Command,
    matches: clap::ArgMatches,
}

pub(crate) async fn parse(mut args: Vec<String>) -> (Cli, Invocation) {
    let original = args.len();
    let parsed = loop {
        let mut root = command();
        let parsed = root
            .try_get_matches_from_mut(&args)
            .and_then(|matches| Ok((Cli::from_arg_matches(&matches)?, matches)));
        match parsed {
            Ok((cli, matches)) => break (cli, Invocation { root, matches }),
            Err(error) => {
                if args.len() < original + 3
                    && let Some(completed) = grund_cli::attended::complete(&args, &error).await
                {
                    args = completed;
                    continue;
                }
                refuse(&error, &args);
            }
        }
    };
    if args.len() > original {
        grund_cli::attended::ran(&args);
    }
    parsed
}

fn refuse(error: &clap::Error, args: &[String]) -> ! {
    let telemetry = grund_cli::telemetry::start();
    match grund_cli::usage_error(error, args) {
        Some(status) => telemetry.exit(status),
        None => grund_cli::telemetry::clap_exit(telemetry, error),
    }
}

pub(crate) async fn run(
    client: grund_cli::Command,
    invocation: Invocation,
    revision: &'static str,
) -> ! {
    let telemetry = grund_cli::telemetry::start();
    grund_cli::telemetry::record(&telemetry, &invocation.root, &invocation.matches);
    drop(invocation);
    let status = grund_cli::run(client, command(), revision, &telemetry).await;
    telemetry.exit(status)
}
