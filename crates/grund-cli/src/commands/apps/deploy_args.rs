use std::path::PathBuf;

use clap::Args;

use super::*;

/// `grund app deploy`.
#[derive(Debug, Args)]
pub struct DeployArgs {
    #[arg(
        value_name = "APP",
        help = "The app. Default: every app the file declares"
    )]
    pub app: Option<String>,

    #[arg(
        short = 'f',
        long,
        value_name = "FILE",
        help = "The grund.yaml to deploy. Default: ./grund.yaml when --image is not given"
    )]
    pub file: Option<PathBuf>,

    #[arg(
        long,
        value_name = "REF",
        help = "Deploy from flags: the image, such as nginx:1.27 or ghcr.io/acme/shop@sha256:…",
        conflicts_with = "file"
    )]
    pub image: Option<String>,

    #[arg(
        long = "port",
        value_name = "NAME=PORT[/PROTOCOL]",
        help = "With --image: a port, protocol http (default), h2c or tcp. Repeat for more"
    )]
    pub ports: Vec<String>,

    #[arg(
        long = "public",
        value_name = "NAME",
        help = "With --image: publish this port. On custom-only instances, bind a verified domain to an existing private app first"
    )]
    pub public: Vec<String>,

    #[arg(
        long = "env",
        value_name = "KEY=VALUE",
        help = "With --image: an environment variable. Repeat for more"
    )]
    pub env: Vec<String>,

    #[arg(
        long = "secret-env",
        value_name = "ENV=SECRET",
        help = "With --image: hand the app's secret SECRET to it as ENV"
    )]
    pub secret_env: Vec<String>,

    #[arg(
        long,
        value_name = "MIB",
        help = "With --image: memory per copy, MiB. Default: 512"
    )]
    pub memory_mib: Option<u64>,

    #[arg(
        long,
        value_name = "VCPU",
        help = "With --image: CPU per copy, in vCPU (0.5 = half a CPU). Default: 1"
    )]
    pub cpu: Option<f64>,

    #[arg(
        long,
        value_name = "PATH",
        help = "With --image: ready when GET PATH answers 2xx or 3xx"
    )]
    pub check_http: Option<String>,

    #[arg(
        long,
        help = "With --image: ready when a TCP connect succeeds",
        conflicts_with = "check_http"
    )]
    pub check_tcp: bool,

    #[arg(
        long,
        value_name = "N",
        help = "Copies to run, 1 to 20 (a setting, applied before the release)"
    )]
    pub copies: Option<u32>,

    #[arg(
        long,
        value_name = "TEXT",
        help = "Where the deploy came from, shown in the history: a commit, a CI run. At most 200 bytes"
    )]
    pub note: Option<String>,

    #[arg(long, help = "Refuse an app that does not exist instead of making it")]
    pub no_create: bool,
    #[arg(
        long,
        value_name = "VERSION",
        help = "Refuse a deploy if the app changed since this GetApp/preview version"
    )]
    pub expected_version: Option<i64>,

    #[command(flatten)]
    pub follow: Follow,

    #[arg(
        long,
        help = "Check everything a deploy checks, resolve the image, and show the release it would make and what changes. Nothing is written"
    )]
    pub dry_run: bool,

    #[arg(
        last = true,
        value_name = "COMMAND",
        help = "With --image: the command and its arguments, after --, replacing the image's"
    )]
    pub command: Vec<String>,
}
