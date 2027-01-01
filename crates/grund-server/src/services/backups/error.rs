#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("no such backup or app-owned volume")]
    NotFound,
    #[error("backup destination version changed")]
    Conflict,
    #[error("this volume is not an attached, managed, backup-requested volume")]
    Ineligible,
    #[error("invalid backup destination: {0}")]
    Invalid(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}
