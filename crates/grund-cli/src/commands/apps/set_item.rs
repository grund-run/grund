use clap::Subcommand;

/// One setting `grund app set` changes.
#[derive(Debug, Subcommand)]
pub enum SetItem {
    #[command(about = "The image (a new release)")]
    Image {
        #[arg(value_name = "REF")]
        reference: String,
    },
    #[command(about = "Environment variables: set some, unset some (a new release)")]
    Env {
        #[arg(value_name = "KEY=VALUE")]
        set: Vec<String>,
        #[arg(
            long,
            value_name = "KEY",
            help = "Remove this variable. Repeat for more"
        )]
        unset: Vec<String>,
    },
    #[command(
        name = "secret-env",
        about = "Secrets handed to the app as environment variables (a new release)"
    )]
    SecretEnv {
        #[arg(value_name = "ENV=SECRET")]
        set: Vec<String>,
        #[arg(
            long,
            value_name = "ENV",
            help = "Stop handing this variable. Repeat for more"
        )]
        unset: Vec<String>,
    },
    #[command(about = "Replace the ports (a new release)")]
    Ports {
        #[arg(value_name = "NAME=PORT[/PROTOCOL]", required = true)]
        ports: Vec<String>,
        #[arg(
            long = "public",
            value_name = "NAME",
            help = "Publish this port. On custom-only instances, bind a verified domain first"
        )]
        public: Vec<String>,
    },
    #[command(about = "When a copy is ready (a new release)")]
    Check {
        #[arg(
            long,
            value_name = "PATH",
            group = "kind",
            help = "GET PATH answers 2xx or 3xx"
        )]
        http: Option<String>,
        #[arg(long, group = "kind", help = "A TCP connect succeeds")]
        tcp: bool,
        #[arg(
            long,
            group = "kind",
            help = "No check: ready once the process has run a while"
        )]
        none: bool,
        #[arg(
            long,
            value_name = "PORT",
            help = "The port to check. Default: the first"
        )]
        port: Option<u32>,
        #[arg(long, value_name = "MS", help = "500 to 60000. Default: 2000")]
        interval_ms: Option<u32>,
        #[arg(
            long,
            value_name = "MS",
            help = "100 to 30000, below the interval. Default: 1000"
        )]
        timeout_ms: Option<u32>,
    },
    #[command(about = "Memory and CPU per copy (a new release)")]
    Resources {
        #[arg(long, value_name = "MIB", help = "16 to 262144")]
        memory_mib: Option<u64>,
        #[arg(long, value_name = "VCPU", help = "0.01 to 64")]
        cpu: Option<f64>,
    },
    #[command(
        about = "The command and its arguments, after --, replacing the image's (a new release)"
    )]
    Command {
        #[arg(last = true, value_name = "ARG")]
        args: Vec<String>,
        #[arg(long, help = "Run what the image says again", conflicts_with = "args")]
        clear: bool,
    },
    #[command(about = "How many copies run, 1 to 20 (a setting)")]
    Copies {
        #[arg(value_name = "N")]
        copies: u32,
    },
    #[command(about = "Which machines run the copies and how they spread (a setting)")]
    Placement {
        #[arg(
            long = "label",
            value_name = "KEY=VALUE",
            help = "A label a machine must carry. Repeat for more"
        )]
        labels: Vec<String>,
        #[arg(long, value_parser = ["own", "hosted", "any"], help = "Own machines, hosted ones, or any")]
        kind: Option<String>,
        #[arg(
            long,
            value_name = "KEY",
            help = "Spread copies over this label's values, such as zone"
        )]
        spread_by: Option<String>,
        #[arg(long, value_name = "APP", help = "Prefer machines running this app")]
        near: Vec<String>,
        #[arg(long, value_name = "APP", help = "Avoid machines running this app")]
        apart: Vec<String>,
        #[arg(
            long = "machine",
            value_name = "NAME",
            help = "Only these machines, by name"
        )]
        machines: Vec<String>,
        #[arg(long, help = "Any machine, spread over machines: forget every rule")]
        clear: bool,
    },
    #[command(
        name = "auto-rollback",
        about = "Roll back on its own when a release fails (a setting)"
    )]
    AutoRollback {
        #[arg(value_parser = ["on", "off"])]
        value: String,
    },
}
