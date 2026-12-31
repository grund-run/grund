//! What handlers and components ask for, through extension traits on
//! [`crate::state::State`] (skills D-1): `state.accounts()`,
//! `state.sessions()`, `state.limits()`, `state.passwords()`,
//! `state.organisations()`, `state.machines()`.

pub mod account_events;
pub mod accounts;
pub mod agent_updates;
pub mod agents;
pub mod app_telemetry;
pub mod apps;
pub mod backups;
pub mod billing;
pub mod capacity;
pub mod device_logins;
pub mod domain_status;
pub mod domains;
pub mod entitlements;
pub mod entry;
pub mod limits;
pub mod machines;
pub mod mail;
pub mod maintenance;
pub mod networks;
pub mod organisations;
pub mod outbox;
pub mod passwords;
pub mod registry_credentials;
pub mod relays;
pub mod release_scope;
pub mod runs;
pub mod sealing;
pub mod secret_envelope;
pub mod secret_kek;
pub mod sessions;
pub mod stack_release;
pub mod stacks;
pub mod terminators;
pub mod tokens;
pub mod volumes;

pub use accounts::AccountsState;
pub use agent_updates::AgentUpdatesState;
pub use backups::BackupsState;
pub use device_logins::DeviceLoginsState;
pub use domains::DomainsState;
pub use entitlements::EntitlementsState;
pub use limits::LimitsState;
pub use machines::MachinesState;
pub use organisations::OrganisationsState;
pub use passwords::PasswordsState;
pub use registry_credentials::RegistryCredentialsState;
pub use relays::RelaysState;
pub use runs::RunsState;
pub use sessions::SessionsState;
pub use stacks::StacksState;
pub use tokens::TokensState;
pub use volumes::VolumesState;
