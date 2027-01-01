//! New own-machine setup codes, admitted by the installed extensions.
//!
//! Only minting asks for consent. Enrolled machines, their reconnects, VM
//! join codes and running workloads never pass through this gate.

use grund_domain::machine::TokenKind;
use uuid::Uuid;

use super::{Machines, MintOutcome};

/// Why an installed extension refused a new own-machine setup code.
pub const NEEDS_PLAN: &str = "This organisation needs a plan. Pick one in Billing to add machines.";

impl Machines {
    /// Mints an organisation's own-machine setup code when every installed
    /// extension admits a new enrolment. `None` means an extension refused
    /// and nothing was minted; show [`NEEDS_PLAN`].
    pub async fn mint_own(
        &self,
        organisation_id: Uuid,
        name: &str,
        ttl_seconds: i32,
        minted_by: Uuid,
    ) -> anyhow::Result<Option<MintOutcome>> {
        if !self.state.own_machine_enrolment(organisation_id).await? {
            return Ok(None);
        }
        self.mint(
            TokenKind::Organisation,
            Some(organisation_id),
            None,
            name,
            ttl_seconds,
            minted_by,
        )
        .await
        .map(Some)
    }
}

#[cfg(test)]
#[path = "own_tests.rs"]
mod tests;
