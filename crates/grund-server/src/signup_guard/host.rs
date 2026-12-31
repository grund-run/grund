//! What sign-up protection needs from the running server. The checks ask a
//! [`Host`] rather than the server's state, so they depend on nothing the
//! services depend on; `State` is the host (`state_host.rs`).

use std::future::Future;

use uuid::Uuid;

use super::config::SignupGuardArgs;

/// The server, as sign-up protection sees it.
pub trait Host: Sync {
    /// The database the counters live in.
    fn pool(&self) -> &sqlx::PgPool;
    /// The key counters are stored under (the instance's throttle subkey).
    fn throttle_key(&self) -> [u8; 32];
    /// The server-wide settings.
    fn guard(&self) -> &SignupGuardArgs;
    /// The organisation whose members hear operator alerts, if any.
    fn operator(&self) -> impl Future<Output = anyhow::Result<Option<Uuid>>> + Send;
}
