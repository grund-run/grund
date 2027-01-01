use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    declarative_files::{file, service, volume},
    declarative_prune_cli::grund,
    declarative_stacks::settled,
    release_tokens::Forest,
    stack_lifecycle::call,
    stacks::token,
    volume_claims::ship_as,
    volume_create::holds_volumes,
    volume_resources::volumes,
};

fn attach(f: &Forest, stack: &str, key: &str) -> Value {
    json!({"organisation": f.org, "volume": "shop-data", "stack": stack, "service": "db",
        "mount": "data", "idempotencyKey": key})
}

async fn lifecycle(f: &Forest) -> anyhow::Result<Value> {
    let get = json!({"organisation": f.org, "volume": "shop-data"});
    Ok(volumes(f, "GetVolume", get, 200).await?["volume"]["lifecycle"].clone())
}

async fn hand(f: &Forest) -> anyhow::Result<Value> {
    holds_volumes(f).await?;
    let create = json!({"organisation": f.org, "volume": "shop-data", "machine": "stack-box", "idempotencyKey": "c-1"});
    let made = volumes(f, "CreateVolume", create, 200).await?;
    let yaml = format!("# hand made\n{}", file("hand", &[service(f, "db", "")]));
    let body = json!({"organisation": f.org, "yaml": yaml, "idempotencyKey": "hand-1"});
    call(&f.when, &f.then, "DeployStack", body).await?;
    f.then.status(200)?;
    settled(f, "hand").await?;
    Ok(made)
}

#[tokio::test]
async fn a_volume_is_attached_to_a_hand_made_stack_and_detached_but_never_edited_into_a_managed_one()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let made = hand(&f).await?;

    let attached = volumes(&f, "AttachVolume", attach(&f, "hand", "a-1"), 200).await?;
    ensure!(
        attached["stackOperation"]
            .as_str()
            .is_some_and(|op| !op.is_empty()),
        "{attached}"
    );
    let stack = settled(&f, "hand").await?;
    ensure!(
        volume(&stack, "db")?["volumeId"] == made["volume"]["volumeId"],
        "{stack}"
    );
    let text = stack["yaml"].as_str().unwrap_or_default();
    ensure!(
        text.starts_with("# hand made\n") && text.contains("name: shop-data"),
        "{text}"
    );
    ensure!(lifecycle(&f).await? == "attached");
    volumes(&f, "AttachVolume", attach(&f, "hand", "a-2"), 400).await?;

    let full = token(&f.when, &f.then, &f.org, "admin", "TOKEN_SCOPE_FULL", &[]).await?;
    let detached = grund(
        &f,
        full.trim_start_matches("Bearer "),
        &["volume", "detach", "shop-data"],
    )
    .await?;
    ensure!(
        detached["stackOperation"]
            .as_str()
            .is_some_and(|op| !op.is_empty()),
        "{detached}"
    );
    let stack = settled(&f, "hand").await?;
    ensure!(
        !stack["yaml"]
            .as_str()
            .unwrap_or_default()
            .contains("shop-data"),
        "{stack}"
    );
    ensure!(lifecycle(&f).await? == "released");

    ship_as(&f, "managed", "", "r-1").await?;
    let refused = volumes(&f, "AttachVolume", attach(&f, "managed", "a-3"), 400).await?;
    ensure!(
        refused["message"] == "managed declaratively: change forest.cue",
        "{refused}"
    );
    Ok(())
}

#[tokio::test]
async fn the_volumes_page_attaches_a_volume_to_a_stack_service_and_detaches_it()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    hand(&f).await?;
    let page = format!("/{}/volumes", f.org);
    f.when.visiting(&page).await?;
    f.then
        .status(200)?
        .body_contains("Attach a volume to a stack")?
        .body_contains("db in hand")?;
    let action = format!("{page}/change");
    let attach = [
        ("change", "attach"),
        ("volume", "shop-data"),
        ("service", "hand/db"),
        ("mount", "data"),
        ("path", ""),
    ];
    f.when.submitting(&page, &action, &attach).await?;
    f.then.redirects_to(&format!("{page}?done=attached"))?;
    settled(&f, "hand").await?;
    ensure!(lifecycle(&f).await? == "attached");
    f.when.visiting(&page).await?;
    f.then.status(200)?.body_contains("value=\"detach\"")?;
    let detach = [("change", "detach"), ("volume", "shop-data")];
    f.when.submitting(&page, &action, &detach).await?;
    f.then.redirects_to(&format!("{page}?done=detached"))?;
    settled(&f, "hand").await?;
    ensure!(lifecycle(&f).await? == "released");
    Ok(())
}
