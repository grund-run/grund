use crate::{
    commands,
    error::{CliError, Code},
    output::{self, Format},
};

pub fn usage_error(error: &clap::Error, args: &[String]) -> Option<i32> {
    use clap::error::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        return None;
    }
    let mut arguments = args.iter().skip(1);
    let first = loop {
        let argument = arguments.next()?;
        if matches!(argument.as_str(), "--instance" | "--org") {
            arguments.next()?;
            continue;
        }
        if !argument.starts_with('-') {
            break argument;
        }
    };
    if !commands::CLIENT_NOUNS.contains(&first.as_str()) {
        return None;
    }
    let wants_json = args.iter().enumerate().any(|(i, a)| {
        a == "--json"
            || a == "--output=json"
            || a == "-ojson"
            || ((a == "-o" || a == "--output") && args.get(i + 1).is_some_and(|v| v == "json"))
    }) || std::env::var("GRUND_OUTPUT").is_ok_and(|v| v == "json");
    if !wants_json {
        return None;
    }
    let rendered = error.render().to_string();
    let message = rendered
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("the command line is not valid")
        .trim_start_matches("error: ")
        .to_string();
    let usage = rendered
        .lines()
        .find(|l| l.starts_with("Usage:"))
        .map(|l| l.trim_start_matches("Usage:").trim().to_string())
        .unwrap_or_default();
    let mut refusal = CliError::usage(message);
    if !usage.is_empty() {
        refusal = refusal.hint(format!(
            "usage: {usage}; grund describe --json lists every command"
        ));
    }
    output::print_error(&refusal, Format::Json);
    Some(Code::Usage.exit_status())
}
