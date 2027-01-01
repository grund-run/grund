use grund_store::{volume_resources::OrganisationVolume, volumes::VolumeRow};

use super::acts::{Act, actions};

pub struct VolumeItem {
    pub name: String,
    pub version: String,
    pub claim: String,
    pub detail: String,
    pub lifecycle: String,
    pub label: &'static str,
    pub tone: &'static str,
    pub actions: Vec<Act>,
}

pub const GROUPS: [(&str, &str); 4] = [
    ("attached", "Attached"),
    ("released", "Released"),
    ("available", "Available"),
    ("deleting", "Deleting"),
];

pub fn item(volume: &OrganisationVolume, role: &str) -> VolumeItem {
    let row = &volume.row;
    let (label, tone) = lifecycle(&volume.lifecycle);
    VolumeItem {
        name: row
            .volume_name
            .clone()
            .unwrap_or_else(|| row.volume_id.to_string()),
        version: row.stream_version.to_string(),
        claim: claim(volume),
        detail: detail(row, &volume.lifecycle),
        lifecycle: volume.lifecycle.clone(),
        label,
        tone,
        actions: actions(
            &volume.lifecycle,
            &row.reclaim,
            role,
            volume.stack_name.is_some(),
        ),
    }
}

fn lifecycle(lifecycle: &str) -> (&'static str, &'static str) {
    match lifecycle {
        "attached" => ("Attached", "ok"),
        "released" => ("Released", "orange"),
        "deleting" => ("Deleting", "danger"),
        _ => ("Available", "muted"),
    }
}

fn claim(volume: &OrganisationVolume) -> String {
    let holder = match (&volume.stack_name, &volume.claim_service, &volume.app_name) {
        (Some(stack), Some(service), _) => format!("service {service} of stack {stack}"),
        (_, _, Some(app)) => format!("app {app}"),
        _ => return "Not claimed".into(),
    };
    if volume.lifecycle == "attached" {
        format!("Used by {holder}")
    } else {
        format!("Last used by {holder}")
    }
}

fn detail(row: &VolumeRow, lifecycle: &str) -> String {
    let mut parts = vec![format!("reclaim: {}", row.reclaim)];
    if let Some(size) = row.size_gib {
        parts.push(format!("{size} GiB"));
    }
    if row.backup && lifecycle == "attached" {
        parts.push("backed up".into());
    } else if row.backup {
        parts.push("backups paused: not attached".into());
    }
    if let Some(at) = row.purge_after.filter(|_| lifecycle == "deleting") {
        parts.push(format!("purged after {}", at.format("%-d %b %Y %H:%M UTC")));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests;
