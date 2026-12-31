//! What a token reaches beyond [`super::AUTHORIZATION`]: an app-limited
//! token never manages volumes, and a release token reaches only the
//! procedures `services::release_scope` lists.

use connectrpc::ConnectError;

use crate::services::{release_scope, tokens::TokenCaller};

/// Refuses `token` a procedure its apps or scope keep it from; sessions and
/// other callers pass untouched.
pub fn admits(path: &str, token: Option<&TokenCaller>) -> Result<(), ConnectError> {
    if path.starts_with("/grund.volume.v1.VolumeService/")
        && token.is_some_and(|token| token.apps.is_some())
    {
        return Err(ConnectError::permission_denied(
            "an app-limited token cannot manage volumes",
        ));
    }
    release_scope::admits(path, token)
}
