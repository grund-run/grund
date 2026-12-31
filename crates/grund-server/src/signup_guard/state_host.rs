use std::future::Future;

use uuid::Uuid;

use super::{config::SignupGuardArgs, host::Host};
use crate::state::State;

impl Host for State {
    fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    fn throttle_key(&self) -> [u8; 32] {
        self.secret.derive("throttle")
    }

    fn guard(&self) -> &SignupGuardArgs {
        &self.config.signup_guard
    }

    fn operator(&self) -> impl Future<Output = anyhow::Result<Option<Uuid>>> + Send {
        self.operator_organisation()
    }
}
