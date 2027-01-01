use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    declarative_files::{VOLUME, deleted},
    declarative_prune_cli::grund,
    release_tokens::Forest,
    stacks::token,
    volume_claims::{delete, ship_as},
};

const VOLUMES: &str = "/grund.volume.v1.VolumeService";

pub(super) async fn volumes(
    f: &Forest,
    method: &str,
    body: Value,
    status: u16,
) -> anyhow::Result<Value> {
    f.when
        .calling(&format!("{VOLUMES}/{method}"), &body.to_string())
        .await?;
    f.then.status(status)?;
    f.then.json()
}

async fn change(f: &Forest, method: &str, current: &Value, extra: Value) -> anyhow::Result<Value> {
    let mut body = json!({"organisation": f.org, "volume": "ordered-db-data",
        "expectedVersion": current["version"]});
    body.as_object_mut()
        .expect("an object")
        .extend(extra.as_object().expect("an object").clone());
    Ok(volumes(f, method, body, 200).await?["volume"].clone())
}

async fn listed(f: &Forest, lifecycle: &str) -> anyhow::Result<Vec<Value>> {
    let body = json!({"organisation": f.org, "lifecycle": lifecycle});
    let answer = volumes(f, "ListVolumes", body, 200).await?;
    Ok(answer["volumes"].as_array().cloned().unwrap_or_default())
}

#[tokio::test]
async fn an_owner_frees_deletes_and_restores_a_released_volume_by_name() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = ship_as(&f, "ordered", VOLUME, "r-1").await?;
    let attached = listed(&f, "attached").await?;
    ensure!(
        attached.iter().any(|v| v["volumeName"] == "ordered-db-data"
            && v["stack"] == "ordered"
            && v["service"] == "db"
            && v["reclaim"] == "retain"),
        "the organisation lists its claimed volume: {attached:?}"
    );
    let get = json!({"organisation": f.org, "volume": "ordered-db-data"});
    let claimed = volumes(&f, "GetVolume", get.clone(), 200).await?["volume"].clone();
    let body = json!({"organisation": f.org, "volume": "ordered-db-data",
        "expectedVersion": claimed["version"]});
    let refusal = volumes(&f, "DeleteVolume", body, 400).await?;
    ensure!(
        refusal["message"]
            .as_str()
            .is_some_and(|m| m.contains("service db of stack ordered")),
        "a claimed volume is not deleted: {refusal}"
    );

    delete(&f, "ordered", &first["version"], false).await?;
    deleted(&f, "ordered").await?;
    let released = listed(&f, "released").await?;
    ensure!(
        released.len() == 1 && released[0]["stack"] == "ordered",
        "a deleted stack's volume is released, naming its last claim: {released:?}"
    );
    let bearer = json!({"organisation": f.org, "volume": "ordered-db-data",
        "expectedVersion": released[0]["version"]});
    f.refused(&format!("{VOLUMES}/FreeVolume"), bearer).await?;

    let reclaimed = change(
        &f,
        "SetVolumeReclaim",
        &released[0],
        json!({"reclaim": "delete"}),
    )
    .await?;
    ensure!(reclaimed["reclaim"] == "delete", "{reclaimed}");
    let freed = change(&f, "FreeVolume", &reclaimed, json!({})).await?;
    ensure!(
        freed["lifecycle"] == "available" && freed["stack"].is_null(),
        "{freed}"
    );
    let deleting = change(&f, "DeleteVolume", &freed, json!({})).await?;
    ensure!(
        deleting["lifecycle"] == "deleting" && deleting["purgeAfter"].is_string(),
        "{deleting}"
    );
    let restored = change(&f, "RestoreVolume", &deleting, json!({})).await?;
    ensure!(restored["lifecycle"] == "available", "{restored}");
    let stale = json!({"organisation": f.org, "volume": "ordered-db-data",
        "expectedVersion": deleting["version"]});
    volumes(&f, "FreeVolume", stale, 409).await?;
    Ok(())
}

#[tokio::test]
async fn grund_volume_lists_shows_reclaims_and_frees_a_released_volume_by_name()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = ship_as(&f, "ordered", VOLUME, "r-1").await?;
    delete(&f, "ordered", &first["version"], false).await?;
    deleted(&f, "ordered").await?;
    let full = token(&f.when, &f.then, &f.org, "admin", "TOKEN_SCOPE_FULL", &[]).await?;
    let full = full.trim_start_matches("Bearer ");
    let listed = grund(&f, full, &["volume", "list", "--lifecycle", "released"]).await?;
    ensure!(
        listed["volumes"][0]["volumeName"] == "ordered-db-data",
        "{listed}"
    );
    let shown = grund(&f, full, &["volume", "show", "ordered-db-data"]).await?;
    ensure!(
        shown["stack"] == "ordered" && shown["service"] == "db",
        "{shown}"
    );
    let reclaim = ["volume", "reclaim", "ordered-db-data", "delete"];
    ensure!(grund(&f, full, &reclaim).await?["reclaim"] == "delete");
    let freed = grund(&f, full, &["volume", "free", "ordered-db-data"]).await?;
    ensure!(freed["lifecycle"] == "available", "{freed}");
    Ok(())
}
