//! `grund app` (grund-docs design/cli.md §1): an organisation's apps, over
//! `grund.app.v1.AppService`.
//!
//! A change to what runs (image, env, ports, …) makes a release: the CLI
//! takes the newest release's spec, changes the one item, and deploys it,
//! as the dashboard's Settings does. Copies, placement and automatic
//! rollback are settings, not releases.

use serde_json::json;

use crate::{context::Ctx, error::CliResult, output::Output};

use super::app_telemetry::{LogsArgs, MetricsArgs};

mod args;
mod delete;
mod deploy;
mod deploy_args;
mod edit;
mod edit_settings;
mod file;
mod flags;
mod release;
mod secret;
mod set;
mod set_item;
mod status;
mod update;
mod verb_args;
mod verbs;
mod wait;

pub use args::{AppsAction, AppsCommand};
use deploy::*;
pub use deploy_args::DeployArgs;
use edit::*;
use edit_settings::*;
use flags::*;
use release::*;
use secret::*;
use set::*;
pub use set_item::SetItem;
use status::releases;
pub use status::status;
use update::*;
pub use verb_args::{Follow, SecretsAction, SetArgs, UpdateArgs};
use verbs::*;
use wait::*;

const SERVICE: &str = "grund.app.v1.AppService";

const APPS: &[(&str, &str)] = &[
    ("NAME", "/name"),
    ("STACK", "/stack"),
    ("SERVICE", "/service"),
    ("RELEASE", "/currentRelease"),
    ("COPIES", "/settings/copies"),
    ("ROLLOUT", "/rollout/state"),
];

const RESTORABLE_APPS: &[(&str, &str)] = &[("NAME", "/name"), ("RESTORABLE UNTIL", "/purgeAfter")];

const RELEASES: &[(&str, &str)] = &[
    ("RELEASE", "/number"),
    ("OUTCOME", "/outcome"),
    ("SOURCE", "/source"),
    ("IMAGE", "/spec/image"),
    ("BY", "/createdBy"),
    ("CREATED", "/createdAt"),
];

const SECRETS: &[(&str, &str)] = &[
    ("NAME", "/name"),
    ("VERSION", "/version"),
    ("UPDATED", "/updatedAt"),
];

/// Runs a `grund app` verb.
pub async fn run(ctx: &Ctx, action: AppsAction) -> CliResult<Output> {
    let api = ctx.api()?;
    let org = ctx.org(&api).await?;
    let (api, org) = (&api, org.as_str());
    match action {
        AppsAction::List => {
            let answer = api
                .call(&format!("{SERVICE}/ListApps"), json!({"organisation": org}))
                .await?;
            Ok(Output::table(answer, "/apps", APPS))
        }
        AppsAction::Deleted => {
            let request = json!({"organisation": org});
            let answer = api
                .call(&format!("{SERVICE}/ListRestorableApps"), request)
                .await?;
            Ok(Output::table(answer, "/apps", RESTORABLE_APPS))
        }
        AppsAction::Restore { app, dry_run } => restore(api, org, app, dry_run).await,
        AppsAction::Show { app } => Ok(Output::fields(get_app(api, org, &app).await?)),
        AppsAction::Status { app } => {
            let answer = get_app(api, org, &app).await?;
            Ok(Output::fields(status(&answer["app"])))
        }
        AppsAction::Logs(args) => super::app_telemetry::logs(api, org, args).await,
        AppsAction::Metrics(args) => super::app_telemetry::metrics(api, org, args).await,
        AppsAction::Updates {
            app,
            check,
            dry_run,
        } => updates(api, org, app, check, dry_run).await,
        AppsAction::Update(args) => update(ctx, api, org, args).await,
        AppsAction::History { app } => {
            let request = json!({"organisation": org, "name": app});
            let answer = api
                .call(&format!("{SERVICE}/ListReleases"), request)
                .await?;
            Ok(Output::table(answer, "/releases", RELEASES))
        }
        AppsAction::Create {
            app,
            copies,
            dry_run,
        } => create(api, org, app, copies, dry_run).await,
        AppsAction::Deploy(args) => deploy(ctx, api, org, args).await,
        AppsAction::Set(args) => set(ctx, api, org, args).await,
        AppsAction::Rollback {
            app,
            release,
            follow,
            dry_run,
        } => rollback(ctx, api, org, (app, release), follow, dry_run).await,
        AppsAction::Delete {
            app,
            yes,
            dry_run: preview,
            delete_volumes,
        } => {
            let d = delete::Delete {
                app,
                yes,
                preview,
                delete_volumes,
            };
            delete::delete(ctx, api, org, d).await
        }
        AppsAction::Secret { action } => secret(ctx, api, org, action).await,
    }
}

#[cfg(test)]
mod tests;
