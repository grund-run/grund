use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    apps::data_dir,
    declarative_files::{deleted, stack, volume},
    declarative_prune::seed,
    fixtures::grund_binary,
    machines::origin,
    release_tokens::Forest,
    stacks::token,
};

pub(super) async fn grund(f: &Forest, token: &str, args: &[&str]) -> anyhow::Result<Value> {
    let home = data_dir();
    std::fs::create_dir_all(&home)?;
    let mut command = std::process::Command::new(grund_binary());
    command
        .args(args)
        .args(["--org", &f.org, "--json"])
        .env_clear()
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GRUND_INSTANCE", origin(&f.when))
        .env("GRUND_TOKEN", token);
    let output = tokio::task::spawn_blocking(move || command.output()).await??;
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        output.status.success(),
        "grund {args:?}: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_str(&stdout)?)
}

#[tokio::test]
async fn grund_stack_prune_deletes_every_stack_of_an_owner_and_keeps_their_volumes_as_orphans()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    seed(&f, "first", "retired", false).await?;
    seed(&f, "second", "retired", true).await?;
    seed(&f, "other", "shop", false).await?;
    let full = token(&f.when, &f.then, &f.org, "admin", "TOKEN_SCOPE_FULL", &[]).await?;
    let full = full.trim_start_matches("Bearer ");
    let args = [
        "stack",
        "prune",
        "--owner",
        "retired",
        "--destination",
        "grund-dev",
        "--yes",
    ];
    let pruned = grund(&f, full, &args).await?;
    ensure!(
        pruned["deleted"] == json!(["first"]) && pruned["kept"] == json!(["second"]),
        "{pruned}"
    );
    let gone = deleted(&f, "first").await?;
    ensure!(volume(&gone, "web")?["orphaned"] == true, "{gone}");
    let again = grund(&f, full, &args).await?;
    ensure!(again == pruned, "{again}");
    for name in ["second", "other"] {
        ensure!(
            stack(&f, name).await?["status"] == "ready",
            "{name} was pruned"
        );
    }
    Ok(())
}

#[tokio::test]
async fn grund_stack_purge_orphan_erases_a_pruned_stacks_volumes() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    seed(&f, "first", "retired", false).await?;
    let full = token(&f.when, &f.then, &f.org, "admin", "TOKEN_SCOPE_FULL", &[]).await?;
    let full = full.trim_start_matches("Bearer ");
    let args = [
        "stack",
        "prune",
        "--owner",
        "retired",
        "--destination",
        "grund-dev",
        "--yes",
    ];
    grund(&f, full, &args).await?;
    deleted(&f, "first").await?;
    let purged = grund(&f, full, &["stack", "purge-orphan", "first", "--yes"]).await?;
    let web = volume(&purged["stack"], "web")?;
    ensure!(
        web["orphaned"] != true && web["status"] != "available",
        "{purged}"
    );
    Ok(())
}
