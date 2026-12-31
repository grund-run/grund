//! Which function runs each client command, and the verbs that skip their
//! noun's own `run`.

use super::{
    Command, api, app_telemetry, apps, auth, bundle, contexts, domains, forest, here, machines,
    members, notifications, orgs, registries, runs, secrets, selfdesc, server, stacks, system,
    system_update, tokens, up, volumes,
};
use crate::{context::Ctx, error::CliResult, output::Output};

/// Runs `command`, a group of nouns per function. `None`: it printed what
/// it had to say itself (`grund mcp`, `grund skill`).
pub async fn execute(
    command: Command,
    ctx: &Ctx,
    root: &clap::Command,
    revision: &'static str,
) -> CliResult<Option<Output>> {
    Ok(Some(match command {
        Command::Join(args) => system::install(ctx, args.into_install()).await?,
        Command::Leave(args) => system::uninstall(ctx, args.into_uninstall()).await?,
        Command::Status(_) => here::status(ctx).await?,
        Command::Up(args) => return Err(up::exec(ctx, args)),
        Command::Update(args) => system_update::update(ctx, args).await?,
        Command::Doctor(_) => here::doctor(ctx).await?,
        Command::Bundle(command) => bundle::run(ctx, command.action).await?,
        Command::Server(command) => server::run(ctx, command.action).await?,
        command => return account(command, ctx, root, revision).await,
    }))
}

async fn account(
    command: Command,
    ctx: &Ctx,
    root: &clap::Command,
    revision: &'static str,
) -> CliResult<Option<Output>> {
    Ok(Some(match command {
        Command::Auth(command) => auth_verb(ctx, command.action, revision).await?,
        Command::Context(command) => contexts::run(ctx, command.action).await?,
        Command::Org(command) => orgs::run(ctx, command.action).await?,
        Command::App(command) => return app_verb(ctx, command.action).await,
        Command::Stack(command) => return stack_verb(ctx, command.action).await,
        Command::Volume(command) => volumes::run(ctx, command.action).await?,
        Command::Machine(command) => machines::run(ctx, command.action).await?,
        Command::Domain(command) => domains::run(ctx, command).await?,
        command => return organisation(command, ctx, root, revision).await,
    }))
}

async fn organisation(
    command: Command,
    ctx: &Ctx,
    root: &clap::Command,
    revision: &'static str,
) -> CliResult<Option<Output>> {
    Ok(Some(match command {
        Command::Forest(command) => forest::run(ctx, command.action).await?,
        Command::Member(command) => members::run_members(ctx, command.action).await?,
        Command::Notification(command) => notifications::run(ctx, command).await?,
        Command::Registry(command) => registries::run(ctx, command.action).await?,
        Command::Secret(command) => secrets::run(ctx, command.action).await?,
        Command::Api(args) => api::run(ctx, args).await?,
        command => return describing(command, ctx, root, revision).await,
    }))
}

async fn describing(
    command: Command,
    ctx: &Ctx,
    root: &clap::Command,
    revision: &'static str,
) -> CliResult<Option<Output>> {
    Ok(Some(match command {
        Command::Completion(args) => {
            selfdesc::completion(root, args);
            return Ok(None);
        }
        Command::Describe(args) => selfdesc::describe(root, args)?,
        Command::Schema(args) => selfdesc::schema(root, args)?,
        Command::Skill(command) => return selfdesc::skill(ctx, root, command),
        Command::Mcp(_) => {
            Box::pin(crate::mcp::serve(root.clone(), revision)).await?;
            return Ok(None);
        }
        _ => unreachable!("execute, account and organisation run the other commands"),
    }))
}

async fn auth_verb(
    ctx: &Ctx,
    action: auth::AuthAction,
    revision: &'static str,
) -> CliResult<Output> {
    use auth::AuthAction;
    Ok(match action {
        AuthAction::Login(args) => auth::login(ctx, args, revision).await?,
        AuthAction::Logout => auth::logout(ctx).await?,
        AuthAction::Status => auth::status(ctx).await?,
        AuthAction::Token { action } => tokens::run(ctx, action).await?,
    })
}

async fn app_verb(ctx: &Ctx, action: apps::AppsAction) -> CliResult<Option<Output>> {
    match action {
        apps::AppsAction::Logs(args) if args.options.follow => {
            let api = ctx.api()?;
            let org = ctx.org(&api).await?;
            app_telemetry::follow(ctx, &api, &org, args).await?;
            Ok(None)
        }
        action => Ok(Some(apps::run(ctx, action).await?)),
    }
}

async fn stack_verb(ctx: &Ctx, action: stacks::StacksAction) -> CliResult<Option<Output>> {
    use stacks::StacksAction;
    Ok(Some(match action {
        StacksAction::Run(args) => runs::create(ctx, args).await?,
        StacksAction::RunStatus { id } => runs::status(ctx, id).await?,
        StacksAction::RunList(args) => runs::list(ctx, args).await?,
        StacksAction::RunLogs(args) => return runs::logs(ctx, args).await,
        StacksAction::RunCancel {
            id,
            idempotency_key,
            dry_run,
        } => runs::cancel(ctx, id, idempotency_key, dry_run).await?,
        StacksAction::Logs {
            stack,
            service,
            options,
        } if options.follow => {
            stacks::follow(ctx, &stack, &service, options).await?;
            return Ok(None);
        }
        action => stacks::run(ctx, action).await?,
    }))
}
