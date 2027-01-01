use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde_json::Value;

use crate::error::{CliError, Code};

impl CliError {
    pub(super) fn with_rpc(mut self, rpc: &str) -> Self {
        self.rpc = rpc.to_string();
        self
    }
}

pub fn refusal(rpc: &str, status: u16, body: &[u8]) -> CliError {
    let Ok(error) = serde_json::from_slice::<Value>(body) else {
        return CliError::new(
            if status >= 500 {
                Code::Unavailable
            } else {
                Code::Failed
            },
            format!("the instance answered HTTP {status} without a Connect error"),
        )
        .hint("is this the address of a grund instance?")
        .with_rpc(rpc);
    };
    let connect = error["code"].as_str().unwrap_or("unknown");
    if connect == "unimplemented" && rpc.starts_with("grund.machine.v1.HostedMachineService/") {
        let mut error = CliError::new(
            Code::Unavailable,
            "Hosted machines are only available on grund's hosted service.",
        );
        error.reason = "hosted_service_required".into();
        return error;
    }
    let message = error["message"].as_str().unwrap_or(connect).to_string();
    let reason = error["details"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| {
            d["type"]
                .as_str()
                .is_some_and(|t| t.ends_with(".ErrorReason"))
        })
        .find_map(|d| d["value"].as_str().and_then(reason_of))
        .unwrap_or_default();
    let code = match connect {
        "unauthenticated" => Code::Unauthenticated,
        "permission_denied" => Code::PermissionDenied,
        "not_found" => Code::NotFound,
        "already_exists" | "failed_precondition" | "aborted" => Code::Conflict,
        "invalid_argument" | "out_of_range" => Code::Invalid,
        "unavailable" | "deadline_exceeded" | "resource_exhausted" => Code::Unavailable,
        _ => Code::Failed,
    };
    let hint = match code {
        Code::Unauthenticated => "run grund auth login, or set GRUND_TOKEN to a live token",
        Code::PermissionDenied if message.contains("token") => {
            "sign in with grund auth login or use a full organisation token for this change"
        }
        _ => "",
    };
    let mut error = CliError::new(code, message).hint(hint).with_rpc(rpc);
    error.reason = reason;
    error
}

fn reason_of(value: &str) -> Option<String> {
    let bytes = STANDARD_NO_PAD.decode(value.trim_end_matches('=')).ok()?;
    let mut rest = bytes.as_slice();
    while let Some((&tag, after)) = rest.split_first() {
        let (length, after) = varint(after)?;
        let length = usize::try_from(length).ok()?;
        if tag == 0x0a {
            return String::from_utf8(after.get(..length)?.to_vec()).ok();
        }
        if tag & 0x07 != 2 {
            return None;
        }
        rest = after.get(length..)?;
    }
    None
}

fn varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, &bytes[i + 1..]));
        }
    }
    None
}

pub(super) fn root_cause(error: &(dyn std::error::Error + 'static)) -> String {
    let mut cause = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}
