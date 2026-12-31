use std::borrow::Cow;

use crate::services::stacks::{ServiceView, VolumeIntent, VolumeView};

pub fn status(status: &str) -> (&str, &'static str) {
    match status {
        "ready" => ("Ready", "ok"),
        "waiting" => ("Waiting", "orange"),
        "deploying" => ("Deploying", "blue"),
        "rolling_back" => ("Rolling back", "blue"),
        "deleting" => ("Deleting", "blue"),
        "deleted" => ("Deleted", "muted"),
        "halted" => ("Halted", "danger"),
        "degraded" => ("Degraded", "orange"),
        other => (other, "muted"),
    }
}

pub fn service_source(service: &ServiceView) -> Cow<'_, str> {
    match &service.template {
        Some(template) => format!("Template {template} · {}", service.image).into(),
        None => Cow::Borrowed(&service.image),
    }
}

pub fn service_progress(service: &ServiceView) -> String {
    use std::fmt::Write;

    let mut detail = String::with_capacity(96 + service.observed_running_releases.len() * 12);
    let _ = write!(
        detail,
        "{} / {} target ready · Desired release ",
        service.ready, service.copies,
    );
    if service.release == 0 {
        detail.push_str("pending");
    } else {
        let _ = write!(detail, "{}", service.release);
    }
    if service.observed_running_releases.is_empty() {
        detail.push_str(" · No fresh running observations");
    } else {
        detail.push_str(" · Observed running ");
        for (index, release) in service.observed_running_releases.iter().enumerate() {
            if index != 0 {
                detail.push_str(", ");
            }
            let _ = write!(detail, "{release}");
        }
    }
    detail
}

pub fn storage_policy(storage: &VolumeIntent) -> Cow<'static, str> {
    match storage.size_gib {
        None => "Own machine · No enforced quota · No automatic backup".into(),
        Some(size) => format!(
            "Hosted · {size} GiB fixed capacity · No resize · {}",
            if storage.backup_requested {
                "Daily snapshots requested; check Storage for a verified recovery point"
            } else {
                "No automatic backup requested"
            },
        )
        .into(),
    }
}

pub fn volume_detail(volume: &VolumeView) -> Cow<'static, str> {
    let mut detail = storage_policy(&volume.storage);
    if crate::services::stacks::orphans::orphaned(volume) {
        detail.to_mut().push_str(
            " · Orphaned: its service left the stack; kept until an owner purges it \
             (grund stack purge-orphan) or a release adds the service back",
        );
    }
    if let Some(deadline) = volume.purge_after {
        use std::fmt::Write;
        let _ = write!(
            detail.to_mut(),
            " · Scheduled purge {}",
            deadline.format("%Y-%m-%d %H:%M UTC"),
        );
    }
    detail
}
