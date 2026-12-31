//! A billing service's Connect error, kept so callers can tell an operator
//! *why* billing refused instead of a generic "billing is unavailable".
//!
//! The billing service authors these messages for its trusted caller and
//! never puts credentials in them. They are still bounded and stripped of
//! control characters before they reach a log line or an API response.

const MAX_MESSAGE: usize = 300;
const MAX_CODE: usize = 32;

/// What the billing service answered when it did not answer 200.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// HTTP status of the answer.
    pub status: u16,
    /// The Connect error code, e.g. `failed_precondition`, or `unknown`.
    pub code: String,
    /// The billing service's own message; empty when it gave none.
    pub message: String,
}

impl Refusal {
    /// Reads a Connect unary error body. A body that is not a Connect error
    /// still yields the status, with a code derived from it.
    pub fn parse(status: u16, body: &[u8]) -> Self {
        let value: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let code = value["code"]
            .as_str()
            .filter(|code| valid_code(code))
            .map(str::to_owned)
            .unwrap_or_else(|| code_for_status(status).to_owned());
        let message = value["message"].as_str().map(clean).unwrap_or_default();
        Self {
            status,
            code,
            message,
        }
    }

    /// True when retrying the same request cannot succeed.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self.code.as_str(),
            "invalid_argument"
                | "failed_precondition"
                | "not_found"
                | "already_exists"
                | "permission_denied"
                | "out_of_range"
                | "unimplemented"
        )
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() {
            write!(f, "{} (status {})", self.code, self.status)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

fn valid_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_CODE
        && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn code_for_status(status: u16) -> &'static str {
    match status {
        400 => "invalid_argument",
        401 => "unauthenticated",
        403 => "permission_denied",
        404 => "not_found",
        409 => "already_exists",
        429 | 502..=504 => "unavailable",
        _ => "unknown",
    }
}

fn clean(message: &str) -> String {
    let mut out: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if out.len() > MAX_MESSAGE {
        let mut end = MAX_MESSAGE;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out.trim().to_owned()
}

#[cfg(test)]
#[path = "refusal_tests.rs"]
mod tests;
