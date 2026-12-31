//! The Connect service `grund.secret.v1.SecretService` is served on: its
//! own, because a secret's value is larger than any other session call's
//! message.

use std::{sync::Arc, time::Duration};

use connectrpc::{ConnectRpcService, DeadlinePolicy, Limits};

use crate::{
    api::{Authorize, secret::SecretApi},
    state::State,
};

/// The largest secret request: a value is up to 64 KiB, base64 in JSON.
pub const MAX_SECRET_REQUEST_BYTES: usize = 128 * 1024;

/// The secret service, authorized like every other.
pub fn secret_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(connectrpc::Router::new().add_service(Arc::new(SecretApi::new(state))))
        .with_limits(
            Limits::default()
                .with_max_request_body_size(MAX_SECRET_REQUEST_BYTES)
                .with_max_message_size(MAX_SECRET_REQUEST_BYTES),
        )
        .with_deadline_policy(
            DeadlinePolicy::new()
                .with_min(Duration::from_millis(5))
                .with_max(Duration::from_secs(30))
                .with_default_timeout(Duration::from_secs(10)),
        )
        .with_interceptor(authorize)
}
