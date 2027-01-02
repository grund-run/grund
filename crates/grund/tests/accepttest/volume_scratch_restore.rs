use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use serde_json::{Value, json};

use crate::accepttest::{
    declarative_files::deleted, release_tokens::Forest, volume_claims::ship_as,
    volume_resources::volumes, volume_scratch::SCRATCH,
};

const VOLUMES: &str = "/grund.volume.v1.VolumeService";
const DAILY: &str =
    "      volumes:\n        data:\n          path: /data\n          backup: daily\n";
const COPY: &str = "      volumes:\n        data:\n          path: /data\n          name: shop-db-copy\n          existing: true\n";

async fn until(
    f: &Forest,
    what: &str,
    mut read: impl AsyncFnMut() -> anyhow::Result<Option<Value>>,
) -> anyhow::Result<Value> {
    let started = Instant::now();
    loop {
        if let Some(found) = read().await? {
            return Ok(found);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(180),
            "{what} never happened in {}",
            f.org
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn scratch(f: &Forest, method: &str, body: Value) -> anyhow::Result<Value> {
    f.when
        .calling(&format!("{SCRATCH}/{method}"), &body.to_string())
        .await?;
    f.then.status(200)?;
    f.then.json()
}

async fn point(f: &Forest, source: &Value) -> anyhow::Result<Value> {
    let endpoint = std::env::var("GRUND_ACCEPT_S3_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:59010".into());
    let body = json!({"organisation": f.org, "app": source["app"], "volumeId": source["volumeId"],
        "expectedVersion": "0", "idempotencyKey": "scratch-destination", "endpoint": endpoint,
        "bucket": "grund-backup-test", "accessKeyId": "grund-local",
        "secretAccessKey": "grund-local-backup-test-only"});
    volumes(f, "SetBackupDestination", body, 200).await?;
    let points =
        json!({"organisation": f.org, "app": source["app"], "volumeId": source["volumeId"]});
    until(f, "a verified point", async || {
        let listed = volumes(f, "ListRecoveryPoints", points.clone(), 200).await?;
        Ok(listed["points"][0]["snapshotId"]
            .is_string()
            .then_some(listed))
    })
    .await
}

#[tokio::test]
async fn a_scratch_copy_serves_its_stack_and_is_removed_with_it_when_its_lease_ends()
-> anyhow::Result<()> {
    if std::env::var_os("GRUND_ACCEPT_RESTIC_BIN").is_none() {
        eprintln!("skipped: set GRUND_ACCEPT_RESTIC_BIN to the pinned restic executable");
        return Ok(());
    }
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    ship_as(&f, "shop", DAILY, "r-1").await?;
    let named = json!({"organisation": f.org, "volume": "shop-db-data"});
    let source = volumes(&f, "GetVolume", named.clone(), 200).await?["volume"].clone();
    let id = source["volumeId"].as_str().context("source ID")?.to_owned();
    let marker = f._agent.dir.join("volumes").join(&id).join("marker");
    std::fs::write(&marker, b"before the rehearsal")?;
    let points = point(&f, &source).await?;
    let before = volumes(&f, "GetVolume", named.clone(), 200).await?["volume"].clone();

    let restore = json!({"organisation": f.org, "volume": "shop-db-data", "stack": "rehearsal",
        "name": "shop-db-copy", "ttlSeconds": 3600, "idempotencyKey": "scratch-restore"});
    let copy = scratch(&f, "RestoreScratchCopy", restore).await?["copy"].clone();
    ensure!(
        copy["snapshotId"] == points["points"][0]["snapshotId"],
        "the newest point: {copy}"
    );
    let show = json!({"organisation": f.org, "volume": "shop-db-copy"});
    until(&f, "a verified copy", async || {
        let v = volumes(&f, "GetVolume", show.clone(), 200).await?;
        Ok((v["volume"]["lifecycle"] == "available").then_some(v))
    })
    .await?;
    let copied = f
        ._agent
        .dir
        .join("volumes")
        .join(copy["volumeId"].as_str().context("copy ID")?);
    ensure!(
        std::fs::read(copied.join("marker"))? == b"before the rehearsal",
        "the point's bytes"
    );

    ship_as(&f, "rehearsal", COPY, "r-2").await?;
    let claimed = volumes(&f, "GetVolume", show.clone(), 200).await?["volume"].clone();
    ensure!(
        claimed["stack"] == "rehearsal" && claimed["lifecycle"] == "attached",
        "{claimed}"
    );
    let renew = json!({"organisation": f.org, "volume": "shop-db-copy", "ttlSeconds": 60});
    scratch(&f, "RenewScratchCopy", renew).await?;
    until(&f, "expiry", async || {
        let listed = scratch(&f, "ListScratchCopies", json!({"organisation": f.org})).await?;
        let expired = listed["audit"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e["action"] == "expire");
        Ok(expired.then_some(listed))
    })
    .await?;
    deleted(&f, "rehearsal").await?;
    f.when
        .calling(&format!("{VOLUMES}/GetVolume"), &show.to_string())
        .await?;
    let gone = f.then.status_in(&[200, 404])?.json()?;
    ensure!(
        gone["code"] == "not_found" || gone["volume"]["lifecycle"] == "deleting",
        "the copy is erased: {gone}"
    );

    let after = volumes(&f, "GetVolume", named, 200).await?["volume"].clone();
    ensure!(
        after["version"] == before["version"],
        "the source's stream: {before} {after}"
    );
    ensure!(
        std::fs::read(marker)? == b"before the rehearsal",
        "the source's bytes"
    );
    Ok(())
}
