use serde_json::{Value, json};

use super::*;
use crate::{
    context::set_if,
    error::{CliError, CliResult},
};

pub(super) fn split_pair<'a>(text: &'a str, flag: &str) -> CliResult<(&'a str, &'a str)> {
    text.split_once('=')
        .filter(|(k, _)| !k.is_empty())
        .ok_or_else(|| CliError::usage(format!("{text} is not KEY=VALUE")).field(flag.to_string()))
}

pub(super) fn port(text: &str, public: &[String]) -> CliResult<Value> {
    let (name, rest) = text.split_once('=').unwrap_or(("http", text));
    let (number, protocol) = rest.split_once('/').unwrap_or((rest, "http"));
    let number: u32 = number
        .parse()
        .ok()
        .filter(|n| (1..=65535).contains(n))
        .ok_or_else(|| CliError::usage(format!("{text}: the port is 1 to 65535")).field("port"))?;
    let protocol = match protocol {
        "http" => "PROTOCOL_HTTP",
        "h2c" => "PROTOCOL_H2C",
        "tcp" => "PROTOCOL_TCP",
        other => {
            return Err(CliError::usage(format!("{other} is not http, h2c or tcp")).field("port"));
        }
    };
    let mut port = json!({"name": name, "port": number, "protocol": protocol});
    if public.iter().any(|p| p == name) {
        port["public"] = json!(true);
    }
    Ok(port)
}

pub(super) fn cpu_millis(cpu: f64) -> CliResult<u64> {
    let millis = (cpu * 1000.0).round();
    if !(10.0..=64000.0).contains(&millis) {
        return Err(CliError::usage("--cpu is 0.01 to 64 vCPU").field("cpu"));
    }
    Ok(millis as u64)
}

pub(super) fn spec_from_flags(args: &DeployArgs, image: &str) -> CliResult<Value> {
    let mut spec = json!({"image": image});
    let ports = args
        .ports
        .iter()
        .map(|p| port(p, &args.public))
        .collect::<CliResult<Vec<_>>>()?;
    for public in &args.public {
        if !ports.iter().any(|p| p["name"] == json!(public)) {
            return Err(
                CliError::usage(format!("--public {public} names no --port")).field("public"),
            );
        }
    }
    set_if(&mut spec, "ports", ports);
    let env = args
        .env
        .iter()
        .map(|e| split_pair(e, "env").map(|(k, v)| json!({"name": k, "value": v})))
        .collect::<CliResult<Vec<_>>>()?;
    set_if(&mut spec, "env", env);
    let secrets = args
        .secret_env
        .iter()
        .map(|e| split_pair(e, "secret-env").map(|(k, v)| json!({"env": k, "secret": v})))
        .collect::<CliResult<Vec<_>>>()?;
    set_if(&mut spec, "secrets", secrets);
    let mut resources = json!({});
    if let Some(memory) = args.memory_mib {
        resources["memoryMib"] = json!(memory.to_string());
    }
    if let Some(cpu) = args.cpu {
        resources["cpuMillis"] = json!(cpu_millis(cpu)?);
    }
    set_if(&mut spec, "resources", resources);
    if let Some(path) = &args.check_http {
        spec["check"] = json!({"httpPath": path});
    } else if args.check_tcp {
        spec["check"] = json!({"tcp": true});
    }
    set_if(&mut spec, "command", args.command.clone());
    Ok(spec)
}
