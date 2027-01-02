use serde_json::{Value, json};

use super::*;
use crate::error::{CliError, CliResult};

pub(super) fn upsert(list: &mut Vec<Value>, key: &str, name: &str, entry: Value) {
    match list.iter_mut().find(|e| e[key] == json!(name)) {
        Some(existing) => *existing = entry,
        None => list.push(entry),
    }
}

pub(super) fn edit_spec(spec: &mut Value, item: &SetItem) -> CliResult<()> {
    match item {
        SetItem::Image { reference } => spec["image"] = json!(reference),
        SetItem::Env { set, unset } => {
            if set.is_empty() && unset.is_empty() {
                return Err(CliError::usage("give KEY=VALUE to set or --unset KEY").field("env"));
            }
            let mut env = spec["env"].as_array().cloned().unwrap_or_default();
            for pair in set {
                let (k, v) = split_pair(pair, "env")?;
                upsert(&mut env, "name", k, json!({"name": k, "value": v}));
            }
            env.retain(|e| !unset.iter().any(|u| e["name"] == json!(u)));
            spec["env"] = json!(env);
        }
        SetItem::SecretEnv { set, unset } => {
            if set.is_empty() && unset.is_empty() {
                return Err(
                    CliError::usage("give ENV=SECRET to set or --unset ENV").field("secret-env")
                );
            }
            let mut secrets = spec["secrets"].as_array().cloned().unwrap_or_default();
            for pair in set {
                let (k, v) = split_pair(pair, "secret-env")?;
                upsert(&mut secrets, "env", k, json!({"env": k, "secret": v}));
            }
            secrets.retain(|e| !unset.iter().any(|u| e["env"] == json!(u)));
            spec["secrets"] = json!(secrets);
        }
        SetItem::Ports { ports, public } => {
            let ports = ports
                .iter()
                .map(|p| port(p, public))
                .collect::<CliResult<Vec<_>>>()?;
            spec["ports"] = json!(ports);
        }
        SetItem::Check {
            http,
            tcp,
            none,
            port,
            interval_ms,
            timeout_ms,
        } => {
            if *none {
                if let Some(object) = spec.as_object_mut() {
                    object.remove("check");
                }
                return Ok(());
            }
            let mut check = match (http, tcp) {
                (Some(path), _) => json!({"httpPath": path}),
                (None, true) => json!({"tcp": true}),
                (None, false) => {
                    let existing = spec["check"].clone();
                    if existing.is_null() {
                        return Err(
                            CliError::usage("give --http PATH, --tcp or --none").field("check")
                        );
                    }
                    existing
                }
            };
            if let Some(port) = port {
                check["port"] = json!(port);
            }
            if let Some(ms) = interval_ms {
                check["intervalMs"] = json!(ms);
            }
            if let Some(ms) = timeout_ms {
                check["timeoutMs"] = json!(ms);
            }
            spec["check"] = check;
        }
        SetItem::Resources { memory_mib, cpu } => {
            if memory_mib.is_none() && cpu.is_none() {
                return Err(CliError::usage("give --memory-mib or --cpu").field("resources"));
            }
            if !spec["resources"].is_object() {
                spec["resources"] = json!({});
            }
            if let Some(memory) = memory_mib {
                spec["resources"]["memoryMib"] = json!(memory.to_string());
            }
            if let Some(cpu) = cpu {
                spec["resources"]["cpuMillis"] = json!(cpu_millis(*cpu)?);
            }
        }
        SetItem::Command { args, clear } => {
            if *clear || args.is_empty() {
                if !*clear {
                    return Err(
                        CliError::usage("give the command after --, or --clear").field("command")
                    );
                }
                if let Some(object) = spec.as_object_mut() {
                    object.remove("command");
                }
            } else {
                spec["command"] = json!(args);
            }
        }
        SetItem::Copies { .. } | SetItem::Placement { .. } | SetItem::AutoRollback { .. } => {}
    }
    Ok(())
}
