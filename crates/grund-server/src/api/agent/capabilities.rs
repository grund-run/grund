use grund_proto::grund::agent::v1::__buffa::view::{CapabilitiesView, MachineUsageView};

pub(super) fn record(capabilities: Option<&CapabilitiesView<'_>>) -> serde_json::Value {
    let Some(c) = capabilities else {
        return serde_json::json!({});
    };
    let mut capabilities = serde_json::json!({
        "kvm": c.kvm,
        "root": c.root,
        "egress": c.egress,
        "free_vcpus": c.free_vcpus,
        "free_memory_mib": c.free_memory_mib,
        "apps": c.apps,
        "volumes": c.volumes,
        "stack_services": c.stack_services,
        "runs_v1": c.runs_v1,
        "volume_copies": c.volume_copies,
        "arch": c.arch.chars().take(16).collect::<String>(),
        "memory_mib": c.memory_mib,
        "cpu_millis": c.cpu_millis,
        "resources_allocatable": c.resources_allocatable,
        "apps_unavailable_reason": c.apps_unavailable_reason.chars().take(200).collect::<String>(),
        "max_replica_memory_mib": c.max_replica_memory_mib,
        "max_replica_cpu_millis": c.max_replica_cpu_millis,
        "disk_gib": c.disk_gib,
        "vm_replacement_version": c.vm_replacement_version,
    });
    if let Some(usage) = c.usage.as_option() {
        capabilities["usage"] = serde_json::Value::Object(snapshot(usage));
    }
    capabilities
}

fn snapshot(usage: &MachineUsageView<'_>) -> serde_json::Map<String, serde_json::Value> {
    let mut snapshot = serde_json::Map::new();
    if let Some(value) = usage.cpu_millis {
        snapshot.insert("cpu_millis".into(), value.into());
    }
    if let Some(value) = usage.memory_used_bytes {
        snapshot.insert("memory_used_bytes".into(), value.into());
    }
    if let Some(value) = usage.disk_used_bytes {
        snapshot.insert("disk_used_bytes".into(), value.into());
    }
    if let Some(value) = usage.disk_total_bytes {
        snapshot.insert("disk_total_bytes".into(), value.into());
    }
    if let Some(value) = usage.uptime_seconds {
        snapshot.insert("uptime_seconds".into(), value.into());
    }
    if let Some(value) = usage.agent_open_files {
        snapshot.insert("agent_open_files".into(), value.into());
    }
    if let Some(value) = usage.agent_open_files_limit {
        snapshot.insert("agent_open_files_limit".into(), value.into());
    }
    if let Some(sampled_at) = usage.sampled_at.as_option().and_then(|timestamp| {
        let nanos = u32::try_from(timestamp.nanos)
            .ok()
            .filter(|nanos| *nanos < 1_000_000_000)?;
        chrono::DateTime::from_timestamp(timestamp.seconds, nanos)
    }) {
        snapshot.insert(
            "sampled_at".into(),
            sampled_at
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
                .into(),
        );
    }
    snapshot.insert(
        "agent_revision".into(),
        usage
            .agent_revision
            .chars()
            .take(64)
            .collect::<String>()
            .into(),
    );
    snapshot
}
