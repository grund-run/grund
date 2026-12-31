//! The client command tree: nouns, then verbs. Each verb is one function
//! returning an [`Output`], which [`crate::run`] prints.

pub mod api;
pub mod app_telemetry;
pub mod apps;
pub mod auth;
pub mod bundle;
pub mod contexts;
pub mod dispatch;
pub mod domains;
pub mod forest;
pub mod here;
pub mod machines;
pub mod members;
pub mod notifications;
pub mod orgs;
pub mod registries;
pub mod runs;
pub mod secret_calls;
pub mod secrets;
pub mod selfdesc;
pub mod server;
pub mod stacks;
pub mod system;
pub mod system_update;
pub mod tokens;
pub mod up;
pub mod volumes;

use clap::{Args, Subcommand};
pub use dispatch::execute;

use crate::{context::Global, output::Output};

/// The first word of every client command, so a refused command line can
/// be told apart from an operator's.
pub const CLIENT_NOUNS: &[&str] = &[
    "join",
    "leave",
    "status",
    "update",
    "doctor",
    "server",
    "bundle",
    "auth",
    "context",
    "org",
    "app",
    "stack",
    "volume",
    "machine",
    "domain",
    "forest",
    "member",
    "notification",
    "registry",
    "secret",
    "secrets",
    "api",
    "completion",
    "describe",
    "schema",
    "skill",
    "mcp",
];

/// A client command.
#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(about = "Connect this machine to an instance")]
    Join(system::JoinArgs),
    #[command(about = "Disconnect this machine, keeping its identity and data")]
    Leave(system::LeaveArgs),
    #[command(about = "What this computer is signed in to and runs")]
    Status(here::StatusArgs),
    #[command(about = "Run a grund.yaml or compose.yaml on this computer")]
    Up(up::UpArgs),
    #[command(about = "Update grund on this computer")]
    Update(system_update::UpdateArgs),
    #[command(about = "Check this computer and what it connects to")]
    Doctor(here::DoctorArgs),
    #[command(about = "Run your own dashboard here")]
    Server(server::ServerCommand),
    #[command(about = "One release in one file, for computers that fetch nothing")]
    Bundle(bundle::BundleCommand),
    #[command(about = "Sign in and access tokens")]
    Auth(auth::AuthCommand),
    #[command(about = "Switch between instances and organisations")]
    Context(contexts::ContextsCommand),
    #[command(about = "Organisations and the default one")]
    Org(orgs::OrgsCommand),
    #[command(about = "Deploy, inspect and change apps")]
    App(Box<apps::AppsCommand>),
    #[command(about = "Apps deployed together")]
    Stack(Box<stacks::StacksCommand>),
    #[command(about = "Storage that outlives a release")]
    Volume(volumes::VolumesCommand),
    #[command(about = "Your machines and grund machines")]
    Machine(machines::MachinesCommand),
    #[command(about = "Your own web addresses")]
    Domain(domains::DomainsCommand),
    #[command(about = "Connect an organisation to Forest releases")]
    Forest(forest::ForestCommand),
    #[command(about = "Who is in the organisation")]
    Member(members::MembersCommand),
    #[command(about = "What needs your attention")]
    Notification(notifications::NotificationsCommand),
    #[command(about = "Private image registry logins")]
    Registry(registries::RegistriesCommand),
    #[command(
        about = "Organisation secrets stacks take by name",
        visible_alias = "secrets"
    )]
    Secret(secrets::SecretsCommand),
    #[command(about = "Call any API procedure")]
    Api(api::ApiArgs),
    #[command(about = "Shell completion for bash, zsh, fish, elvish or PowerShell")]
    Completion(selfdesc::CompletionArgs),
    #[command(about = "Every command as JSON")]
    Describe(selfdesc::DescribeArgs),
    #[command(about = "JSON Schemas for grund.yaml and output")]
    Schema(selfdesc::SchemaArgs),
    #[command(about = "SKILL.md for coding agents")]
    Skill(selfdesc::SkillCommand),
    #[command(about = "Serve commands as MCP tools")]
    Mcp(selfdesc::McpArgs),
}

/// A noun's flags and its verb.
#[derive(Debug, Args)]
pub struct Noun<A: Subcommand> {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub action: A,
}

impl Command {
    /// The global flags given with it.
    pub fn global(&self) -> &Global {
        match self {
            Command::Join(a) => &a.global,
            Command::Leave(a) => &a.global,
            Command::Status(a) => &a.global,
            Command::Up(a) => &a.global,
            Command::Update(a) => &a.global,
            Command::Doctor(a) => &a.global,
            Command::Server(c) => &c.global,
            Command::Bundle(c) => &c.global,
            Command::Auth(c) => &c.global,
            Command::Context(c) => &c.global,
            Command::Org(c) => &c.global,
            Command::App(c) => &c.global,
            Command::Stack(c) => &c.global,
            Command::Volume(c) => &c.global,
            Command::Machine(c) => &c.global,
            Command::Domain(c) => &c.global,
            Command::Forest(c) => &c.global,
            Command::Member(c) => &c.global,
            Command::Notification(c) => &c.global,
            Command::Registry(c) => &c.global,
            Command::Secret(c) => &c.global,
            Command::Api(a) => &a.global,
            Command::Completion(a) => &a.global,
            Command::Describe(a) => &a.global,
            Command::Schema(a) => &a.global,
            Command::Skill(c) => &c.global,
            Command::Mcp(a) => &a.global,
        }
    }
}

/// `grund.cli.v1.DryRun`: the calls a command would make and what they
/// would change. Nothing was sent.
pub fn dry_run(calls: &[(String, serde_json::Value)], changes: Vec<serde_json::Value>) -> Output {
    let mut value = serde_json::json!({
        "dryRun": true,
        "calls": calls
            .iter()
            .map(|(rpc, request)| serde_json::json!({"rpc": rpc, "request": request}))
            .collect::<Vec<_>>(),
    });
    if !changes.is_empty() {
        value["changes"] = serde_json::Value::Array(changes);
    }
    Output::table(
        value,
        "/changes",
        &[
            ("CHANGE", "/path"),
            ("BEFORE", "/before"),
            ("AFTER", "/after"),
        ],
    )
}

/// `grund.cli.v1.Done`: a command whose answer is empty.
pub fn done(message: impl Into<String>) -> Output {
    Output::line(serde_json::json!({"message": message.into()}), "/message")
}

/// `grund.cli.v1.Change`s from `before` to `after`, as JSON pointers under
/// `prefix`: objects field by field, anything else whole.
pub fn changes(
    prefix: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Vec<serde_json::Value> {
    use serde_json::Value;
    let mut found = Vec::new();
    match (before, after) {
        (Value::Object(old), Value::Object(new)) => {
            let mut keys: Vec<&String> = old.keys().chain(new.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let path = format!("{prefix}/{}", key.replace('~', "~0").replace('/', "~1"));
                found.extend(changes(
                    &path,
                    old.get(key).unwrap_or(&Value::Null),
                    new.get(key).unwrap_or(&Value::Null),
                ));
            }
        }
        (old, new) if old != new => {
            let mut change = serde_json::json!({"path": prefix});
            if !old.is_null() {
                change["before"] = old.clone();
            }
            if !new.is_null() {
                change["after"] = new.clone();
            }
            found.push(change);
        }
        _ => {}
    }
    found
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn changes_name_each_field_that_differs_by_its_pointer() {
        let before =
            json!({"image": "nginx:1.26", "env": [{"name": "A", "value": "1"}], "ports": []});
        let after =
            json!({"image": "nginx:1.27", "env": [{"name": "A", "value": "1"}], "command": ["x"]});
        assert_eq!(
            changes("/spec", &before, &after),
            vec![
                json!({"path": "/spec/command", "after": ["x"]}),
                json!({"path": "/spec/image", "before": "nginx:1.26", "after": "nginx:1.27"}),
                json!({"path": "/spec/ports", "before": []}),
            ]
        );
    }
}
