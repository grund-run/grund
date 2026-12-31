//! The `release` token scope (grund-docs design/declarative-stacks.md §2):
//! what the organisation-bound token of a Forest destination may do.
//!
//! The authorizer refuses it every procedure but [`PROCEDURES`] (and
//! [`PRUNE_PROCEDURES`]), so it never reaches apps, volumes, members,
//! machines, domains, billing or tokens; `DeployStack` then admits it through
//! [`deploy`]. Its maker's role is still asked on each call, as for every
//! token, and only an owner or admin makes one.

use connectrpc::ConnectError;
use grund_proto::grund::stack::v1::DeployStackRequest;

use crate::services::tokens::{TokenCaller, TokenScope};

#[cfg(test)]
mod tests;

/// The procedures a release token may call: stack previews, deploys
/// (creating stacks and confirming removals) and reads, and describing
/// itself.
pub const PROCEDURES: &[&str] = &[
    "/grund.stack.v1.StackService/PreviewStack",
    "/grund.stack.v1.StackService/DeployStack",
    "/grund.stack.v1.StackService/GetStack",
    "/grund.stack.v1.StackService/ListStacks",
    "/grund.token.v1.TokenService/GetCurrentToken",
];

/// The prune path (design §5): the procedure that deletes the stacks a
/// release owns joins this list. `DeleteStack` itself stays refused.
pub const PRUNE_PROCEDURES: &[&str] = &["/grund.stack.v1.StackService/PruneStacks"];

/// Whether `token` is a release token.
pub fn is_release(token: Option<&TokenCaller>) -> bool {
    token.is_some_and(|token| token.scope == TokenScope::Release)
}

/// Refuses a release token any procedure outside [`PROCEDURES`] and
/// [`PRUNE_PROCEDURES`]; every other caller passes untouched.
pub fn admits(path: &str, token: Option<&TokenCaller>) -> Result<(), ConnectError> {
    if is_release(token) && !PROCEDURES.contains(&path) && !PRUNE_PROCEDURES.contains(&path) {
        return Err(ConnectError::permission_denied(
            "a release token can only preview, deploy and read stacks",
        ));
    }
    Ok(())
}

/// What a release token may send to `DeployStack`: anything but launch
/// secret values. Secrets are referenced by name in the stack file.
pub fn deploy(input: &DeployStackRequest) -> Result<(), ConnectError> {
    if !input.secrets.is_empty() {
        return Err(ConnectError::permission_denied(
            "a release token cannot set secret values; reference secrets by name",
        ));
    }
    Ok(())
}
