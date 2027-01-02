use clap::Subcommand;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{api::Api, commands::dry_run, context::Ctx, error::CliResult, output::Output};

const SERVICE: &str = "grund.volume.v1.ScratchCopyService";

const COPIES: &[(&str, &str)] = &[
    ("COPY", "/volume"),
    ("SOURCE", "/source"),
    ("STACK", "/stack"),
    ("STATE", "/status"),
    ("RESTORE", "/restoreStatus"),
    ("EXPIRES", "/expiresAt"),
];

#[derive(Debug, Subcommand)]
pub enum ScratchAction {
    #[command(
        about = "Restore a volume's backup into a new copy that only a new scratch stack may claim until it expires"
    )]
    Restore {
        #[arg(help = "The source volume; it, its app and its backups are never changed")]
        volume: String,
        #[arg(
            long,
            help = "A new stack name: only it may claim the copy, and it is deleted when the copy expires"
        )]
        stack: String,
        #[arg(
            long = "as",
            value_name = "NAME",
            help = "The copy's name (default: VOLUME-copy-XXXXXX)"
        )]
        name: Option<String>,
        #[arg(
            long,
            value_name = "SNAPSHOT",
            help = "The recovery point (default: the newest verified one)"
        )]
        point: Option<String>,
        #[arg(long, default_value = "24h", value_parser = ttl, help = "How long the copy lives: 1m to 168h (or 7d)")]
        ttl: u32,
        #[arg(long, help = "Reuse this key to retry the same request safely")]
        idempotency_key: Option<String>,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
    #[command(
        about = "List live scratch copies and the audit of every restore, renewal, discard and expiry"
    )]
    List,
    #[command(about = "Move a scratch copy's expiry to TTL from now; a shorter lease is allowed")]
    Renew {
        volume: String,
        #[arg(long, value_parser = ttl, help = "The new lifetime from now: 1m to 168h (or 7d)")]
        ttl: u32,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
    #[command(about = "End a scratch copy now: its scratch stack is deleted and the copy erased")]
    Discard {
        volume: String,
        #[arg(long, help = "Do not ask for confirmation")]
        yes: bool,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
}

pub(super) fn ttl(text: &str) -> Result<u32, String> {
    let factor = match text.chars().last() {
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86400,
        _ => 0,
    };
    text[..text.len().saturating_sub(1)]
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|seconds| (60..=7 * 86400).contains(seconds))
        .ok_or_else(|| {
            "use 1m to 168h, in whole minutes, hours or days (for example 90m, 24h or 2d)".into()
        })
}

pub(super) fn request(org: &str, action: &ScratchAction) -> Option<(&'static str, Value)> {
    Some(match action {
        ScratchAction::Restore {
            volume,
            stack,
            name,
            point,
            ttl,
            idempotency_key,
            ..
        } => (
            "RestoreScratchCopy",
            json!({"organisation": org, "volume": volume, "stack": stack,
                "name": name.clone().unwrap_or_default(), "snapshotId": point.clone().unwrap_or_default(),
                "ttlSeconds": ttl, "idempotencyKey": idempotency_key.clone().unwrap_or_else(|| Uuid::now_v7().to_string())}),
        ),
        ScratchAction::Renew { volume, ttl, .. } => (
            "RenewScratchCopy",
            json!({"organisation": org, "volume": volume, "ttlSeconds": ttl}),
        ),
        ScratchAction::Discard { volume, .. } => (
            "DiscardScratchCopy",
            json!({"organisation": org, "volume": volume}),
        ),
        ScratchAction::List => return None,
    })
}

fn preview(action: &ScratchAction) -> bool {
    match action {
        ScratchAction::Restore { dry_run, .. }
        | ScratchAction::Renew { dry_run, .. }
        | ScratchAction::Discard { dry_run, .. } => *dry_run,
        ScratchAction::List => false,
    }
}

pub(super) async fn run(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    action: ScratchAction,
) -> CliResult<Output> {
    let Some((method, body)) = request(org, &action) else {
        let answer = api
            .call(
                &format!("{SERVICE}/ListScratchCopies"),
                json!({"organisation": org}),
            )
            .await?;
        return Ok(Output::table(answer, "/copies", COPIES));
    };
    let procedure = format!("{SERVICE}/{method}");
    if preview(&action) {
        return Ok(dry_run(&[(procedure, body)], vec![]));
    }
    if let ScratchAction::Discard { volume, yes, .. } = &action {
        ctx.confirm(
            *yes,
            &format!(
                "End scratch copy {volume} now; its scratch stack is deleted and the copy erased"
            ),
        )?;
    }
    let answer = api.call(&procedure, body).await?;
    Ok(Output::fields(answer["copy"].clone()))
}

#[cfg(test)]
mod tests;
