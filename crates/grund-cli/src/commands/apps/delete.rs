use serde_json::{Value, json};

use super::SERVICE;
use crate::{
    api::Api,
    commands::{done, dry_run},
    context::Ctx,
    error::CliResult,
    output::Output,
};

pub(super) struct Delete {
    pub(super) app: String,
    pub(super) yes: bool,
    pub(super) preview: bool,
    pub(super) delete_volumes: bool,
}

pub(super) async fn delete(ctx: &Ctx, api: &Api, org: &str, d: Delete) -> CliResult<Output> {
    let listed = api
        .call(
            "grund.volume.v1.VolumeService/ListVolumes",
            json!({"organisation": org, "app": d.app}),
        )
        .await?;
    let volumes = listed["volumes"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut request = json!({"organisation": org, "name": d.app});
    if !volumes.is_empty() {
        request["confirmVolumeCount"] = json!(volumes.len());
    }
    if d.delete_volumes {
        request["deleteVolumes"] = json!(true);
    }
    if d.preview {
        return Ok(dry_run(
            &[(format!("{SERVICE}/DeleteApp"), request)],
            vec![],
        ));
    }
    ctx.confirm(d.yes, &prompt(&d, volumes))?;
    let answer = api.call(&format!("{SERVICE}/DeleteApp"), request).await?;
    Ok(done(format!(
        "Deletion scheduled for {}; restore before {}.",
        d.app,
        answer["purgeAfter"]
            .as_str()
            .unwrap_or("the configured deadline")
    )))
}

fn prompt(d: &Delete, volumes: &[Value]) -> String {
    let app = &d.app;
    let count = volumes.len();
    if !d.delete_volumes {
        return format!(
            "Delete app {app}: stops it now; its {count} volumes follow their reclaim policy: retained ones are released and kept, the rest are erased after the configured window"
        );
    }
    let managed: Vec<&Value> = volumes
        .iter()
        .filter(|v| v["source"].as_str().is_none_or(str::is_empty))
        .collect();
    let host_paths = count - managed.len();
    format!(
        "Delete app {app}: stops it now; {count} volumes, {} will be erased after the configured window (seven days by default); {host_paths} existing host paths remain on their owners' disks",
        measured(&managed)
    )
}

fn measured(managed: &[&Value]) -> String {
    let known = managed.iter().try_fold(0u64, |total, volume| {
        volume["measuredBytes"]
            .as_str()
            .and_then(|n| n.parse::<u64>().ok())
            .or_else(|| volume["measuredBytes"].as_u64())
            .and_then(|bytes| total.checked_add(bytes))
    });
    known.map_or_else(
        || "size unknown".to_string(),
        |bytes| format!("{:.2} GiB measured", bytes as f64 / 1_073_741_824.0),
    )
}
