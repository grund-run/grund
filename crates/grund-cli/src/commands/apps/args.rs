use clap::Subcommand;

use super::*;
use crate::commands::Noun;

/// `grund app`.
pub type AppsCommand = Noun<AppsAction>;

/// What `grund app` does.
#[derive(Debug, Subcommand)]
pub enum AppsAction {
    #[command(about = "The organisation's apps, by name")]
    List,
    #[command(about = "Deleted apps the organisation owner can still restore")]
    Deleted,
    #[command(about = "Restore a deleted app and volumes deleted with it before expiry")]
    Restore {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
    #[command(about = "One app: settings, rollout, every copy and where it runs, secrets' names")]
    Show {
        #[arg(value_name = "APP")]
        app: String,
    },
    #[command(
        about = "Whether an app is live: health (no_release, rolling_out, live, degraded, failed, halted), copies ready of wanted, its rollout"
    )]
    Status {
        #[arg(value_name = "APP")]
        app: String,
    },
    #[command(
        about = "App output, oldest received first; --follow drains history then waits for more",
        long_about = "Read retained app output, oldest received first. Observed times are collection times, not application emission times. Output can contain sensitive data. With --follow, JSON is one ListAppLogsResponse per line and YAML is a stream of documents; Ctrl-C stops following."
    )]
    Logs(LogsArgs),
    #[command(
        about = "Measured CPU and memory over an hour, day or week, with reservations and gaps"
    )]
    Metrics(MetricsArgs),
    #[command(about = "Cached image updates for an app; --check checks for changes now")]
    Updates {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(
            long,
            help = "Check for image changes instead of reading only cached results"
        )]
        check: bool,
        #[arg(
            long,
            requires = "check",
            help = "Show the check request without checking for image changes"
        )]
        dry_run: bool,
    },
    #[command(about = "Apply a checked image update as a new release, keeping other settings")]
    Update(UpdateArgs),
    #[command(about = "An app's releases, newest first, at most 100")]
    History {
        #[arg(value_name = "APP")]
        app: String,
    },
    #[command(about = "Make an app with no release; nothing runs until its first deploy")]
    Create {
        #[arg(
            value_name = "APP",
            help = "[a-z0-9-], 1 to 32 characters; it never changes"
        )]
        app: String,
        #[arg(long, value_name = "N", help = "Copies to run, 1 to 20. Default: 1")]
        copies: Option<u32>,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
    #[command(
        about = "Deploy from grund.yaml (every app it declares, or APP) or from flags (--image …): a new release, rolled out. Makes an app that does not exist yet"
    )]
    Deploy(DeployArgs),
    #[command(about = "Change one setting of an app: a new release for what runs, or a setting")]
    Set(SetArgs),
    #[command(
        about = "A new release running an earlier one's contents, with the secrets' newest values"
    )]
    Rollback {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(
            value_name = "RELEASE",
            help = "The release number to run again (grund app history)"
        )]
        release: u32,
        #[command(flatten)]
        follow: Follow,
        #[arg(
            long,
            help = "Show the request and what would change instead of sending it"
        )]
        dry_run: bool,
    },
    #[command(
        about = "Stop an app now; managed volumes remain recoverable until the configured deadline (seven days by default)"
    )]
    Delete {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(long, help = "Do not ask; needed when nobody can be asked")]
        yes: bool,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
        #[arg(
            long,
            help = "Delete every volume too; otherwise retained volumes are released and kept"
        )]
        delete_volumes: bool,
    },
    #[command(about = "An app's secrets: list their names and versions, set one from stdin")]
    Secret {
        #[command(subcommand)]
        action: SecretsAction,
    },
}
