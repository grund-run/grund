use mire::store::StoreError;

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Native(#[from] StoreError),
    #[error(transparent)]
    Connection(#[from] mire::DatabaseError),
    #[error(transparent)]
    Identity(#[from] mire::store::InvalidId),
    #[error(transparent)]
    Routing(#[from] mire::routing::RoutingError),
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
    #[error("event version conflict")]
    Conflict,
    #[error("invalid or unregistered event decision: {0}")]
    Invalid(&'static str),
    #[error("unresolved native decision: {0}")]
    Pending(String),
}
