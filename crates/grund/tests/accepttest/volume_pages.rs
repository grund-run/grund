use anyhow::ensure;
use serde_json::json;

use crate::accepttest::{
    declarative_files::{VOLUME, deleted},
    release_tokens::Forest,
    volume_claims::{delete, ship_as},
    volume_resources::volumes,
};

async fn version(f: &Forest) -> anyhow::Result<String> {
    let get = json!({"organisation": f.org, "volume": "ordered-db-data"});
    let volume = volumes(f, "GetVolume", get, 200).await?;
    Ok(volume["volume"]["version"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| volume["volume"]["version"].to_string()))
}

#[tokio::test]
async fn the_volumes_page_lists_by_lifecycle_and_the_stack_shows_its_released_volumes()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let page = format!("/{}/volumes", f.org);
    let first = ship_as(&f, "ordered", VOLUME, "r-1").await?;
    f.when.visiting(&page).await?;
    f.then
        .status(200)?
        .body_contains("ordered-db-data")?
        .body_contains("Used by service db of stack ordered")?
        .body_contains("Delete when released")?
        .body_lacks("value=\"free\"")?;

    delete(&f, "ordered", &first["version"], false).await?;
    deleted(&f, "ordered").await?;
    f.when
        .visiting(&format!("/{}/stacks/ordered", f.org))
        .await?;
    f.then
        .status(200)?
        .body_contains("Released volumes")?
        .body_contains("Last used by service db of stack ordered")?;

    let stale = version(&f).await?;
    let free = [
        ("volume", "ordered-db-data"),
        ("version", stale.as_str()),
        ("change", "free"),
    ];
    let action = format!("{page}/change");
    f.when.submitting(&page, &action, &free).await?;
    f.then.redirects_to(&format!("{page}?done=changed"))?;
    f.when.submitting(&page, &action, &free).await?;
    f.then.redirects_to(&format!("{page}?error=changed"))?;
    f.when.visiting(&page).await?;
    let body = f.then.status(200)?.body()?;
    ensure!(
        body.contains("Available") && body.contains("Not claimed"),
        "a freed volume is available and names no claim"
    );
    Ok(())
}
