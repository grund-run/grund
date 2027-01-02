#[derive(Debug, thiserror::Error)]
pub enum ScratchError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Refused(String),
    #[error("this idempotency key was used for another request")]
    Conflict,
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<sqlx::Error> for ScratchError {
    fn from(error: sqlx::Error) -> Self {
        Self::Internal(error.into())
    }
}

impl From<grund_store::work::WorkError> for ScratchError {
    fn from(error: grund_store::work::WorkError) -> Self {
        Self::Internal(error.into())
    }
}

pub fn missing(what: impl Into<String>) -> ScratchError {
    ScratchError::NotFound(what.into())
}

pub fn refused(message: impl Into<String>) -> ScratchError {
    ScratchError::Refused(message.into())
}
