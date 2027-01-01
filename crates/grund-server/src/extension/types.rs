//! Values extensions hand to the core through the extension seam.

use std::{future::Future, pin::Pin};

use chrono::{DateTime, Utc};
use notmad::MadError;
use uuid::Uuid;

/// Machine return intents and whether their app writers are physically detached.
pub type AppDrainReceipts = Vec<(Uuid, bool)>;

/// A way to sign in that an extension offers on the sign-in page.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LoginProvider {
    pub id: String,
    pub name: String,
    pub icon: &'static str,
}

/// An additional way to add a machine, shown only when an extension allows it.
pub struct MachineAddOption {
    pub title: &'static str,
    pub href: String,
}
/// An extension-owned machine visible in an organisation's machine list.
pub struct ExternalMachine {
    pub id: Uuid,
    pub machine_id: Option<Uuid>,
    pub name: String,
    pub state: String,
    pub remove_href: String,
    /// A safe OS label for externally provisioned machines; physical host identity stays hidden.
    pub os: Option<&'static str>,
}

/// An extension's durable capacity refusal or wait, without provider details.
pub struct CapacityWaiting {
    pub reason: String,
    pub message: String,
}

/// A virtual machine's public ID, physical machine ID and lease timestamp.
pub type VmAlias = (Uuid, Uuid, DateTime<Utc>);

/// Long-running work owned by an extension.
pub type ExtensionWorker = Pin<Box<dyn Future<Output = Result<(), MadError>> + Send>>;

/// Resolve against the customer's history at placement. Extension ordering
/// does not determine which of several rentals of the same host was in use.
pub(crate) fn leased_machine_id(
    machine: Uuid,
    placed_at: DateTime<Utc>,
    aliases: &[VmAlias],
) -> Option<Uuid> {
    aliases
        .iter()
        .filter(|(_, backing, since)| *backing == machine && *since <= placed_at)
        .max_by_key(|(_, _, since)| *since)
        .map(|(public, _, _)| *public)
        .filter(|public| *public != machine)
}
