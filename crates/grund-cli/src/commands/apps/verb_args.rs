use clap::{Args, Subcommand};

use super::*;

/// Following a rollout until it ends.
#[derive(Debug, Clone, Args)]
pub struct Follow {
    #[arg(
        long,
        help = "Wait until the rollout is live or failed; exit 9 when it failed"
    )]
    pub wait: bool,
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 600,
        help = "With --wait: give up after this long (exit 8)"
    )]
    pub timeout: u64,
}

/// `grund app update`.
#[derive(Debug, Args)]
pub struct UpdateArgs {
    #[arg(value_name = "APP")]
    pub app: String,
    #[arg(
        long,
        value_name = "REF",
        help = "Choose this exact reference from grund app updates; required when choices differ"
    )]
    pub candidate: Option<String>,
    #[arg(
        long,
        value_name = "SHA256",
        help = "Choose this exact sha256:… content from the checked candidates"
    )]
    pub digest: Option<String>,
    #[command(flatten)]
    pub follow: Follow,
    #[arg(
        long,
        help = "Show the cached selection and request without checking or making a release"
    )]
    pub dry_run: bool,
}

/// `grund app set`.
#[derive(Debug, Args)]
pub struct SetArgs {
    #[arg(value_name = "APP")]
    pub app: String,

    #[command(subcommand)]
    pub item: SetItem,

    #[arg(
        long,
        global = true,
        value_name = "TEXT",
        help = "For a new release: shown in the history"
    )]
    pub note: Option<String>,

    #[arg(
        long,
        global = true,
        help = "For a new release: wait until it is live or failed"
    )]
    pub wait: bool,

    #[arg(
        long,
        global = true,
        value_name = "SECONDS",
        default_value_t = 600,
        help = "With --wait: give up after this long"
    )]
    pub timeout: u64,

    #[arg(
        long,
        global = true,
        help = "Show the request and what changes instead of sending it"
    )]
    pub dry_run: bool,
}

/// What `grund app secret` does.
#[derive(Debug, Subcommand)]
pub enum SecretsAction {
    #[command(about = "The app's secrets: names and versions, never values")]
    List {
        #[arg(value_name = "APP")]
        app: String,
    },
    #[command(
        about = "Store a new version of a secret, its value read from stdin. Releases name it with grund app set APP secret-env"
    )]
    Set {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(value_name = "SECRET", help = "[a-z0-9][a-z0-9-]{0,62}")]
        secret: String,
        #[arg(
            long,
            help = "Keep a final newline of stdin; by default one is dropped"
        )]
        keep_newline: bool,
        #[arg(
            long,
            help = "Show the request (the value redacted) instead of sending it"
        )]
        dry_run: bool,
    },
}
