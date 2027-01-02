use anyhow::{Context, ensure};
use serde_json::json;

use crate::accepttest::{
    release_tokens::Forest,
    volume_claims::ship_as,
    volume_resources::volumes,
    volume_scratch_restore::{DAILY, point, scratch, until},
};

#[tokio::test]
async fn a_copy_discarded_before_any_mount_is_erased_from_its_machine() -> anyhow::Result<()> {
    if std::env::var_os("GRUND_ACCEPT_RESTIC_BIN").is_none() {
        eprintln!("skipped: set GRUND_ACCEPT_RESTIC_BIN to the pinned restic executable");
        return Ok(());
    }
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    ship_as(&f, "shop", DAILY, "r-1").await?;
    let named = json!({"organisation": f.org, "volume": "shop-db-data"});
    let source = volumes(&f, "GetVolume", named, 200).await?["volume"].clone();
    point(&f, &source).await?;
    let restore = json!({"organisation": f.org, "volume": "shop-db-data", "stack": "rehearsal",
        "name": "shop-db-copy", "ttlSeconds": 3600, "idempotencyKey": "scratch-discard"});
    let copy = scratch(&f, "RestoreScratchCopy", restore).await?["copy"].clone();
    let show = json!({"organisation": f.org, "volume": "shop-db-copy"});
    until(&f, "a verified copy", async || {
        let v = volumes(&f, "GetVolume", show.clone(), 200).await?;
        Ok((v["volume"]["lifecycle"] == "available").then_some(v))
    })
    .await?;
    let id = copy["volumeId"].as_str().context("copy ID")?;
    let directory = f._agent.dir.join("volumes").join(id);
    ensure!(directory.is_dir(), "the restored copy is on its machine");

    let discard = json!({"organisation": f.org, "volume": "shop-db-copy"});
    scratch(&f, "DiscardScratchCopy", discard).await?;
    until(&f, "the copy's erasure", async || {
        if directory.exists() {
            return Ok(None);
        }
        let path = "/grund.volume.v1.VolumeService/GetVolume";
        f.when.calling(path, &show.to_string()).await?;
        let answer = f.then.status_in(&[200, 404])?.json()?;
        Ok((answer["code"] == "not_found").then_some(answer))
    })
    .await?;
    Ok(())
}
