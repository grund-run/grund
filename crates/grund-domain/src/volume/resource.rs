//! The types of a volume as an organisation resource (grund-docs
//! design/volumes.md §1-3): its reclaim policy, its claim and its lifecycle.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What happens to a volume when its claim ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reclaim {
    /// Keep it, released, until an owner deletes it.
    #[default]
    Retain,
    /// Delete it, recoverable for the volume delete window.
    Delete,
}

impl Reclaim {
    /// The projection's spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retain => "retain",
            Self::Delete => "delete",
        }
    }
}

/// The one consumer of a volume: a service app and where it mounts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub app_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// The key of the declaration's `volumes` map.
    pub mount: String,
    /// The absolute path in the container.
    pub path: String,
}

/// Why a claim ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unclaim {
    ServiceRemoved,
    StackDeleted,
    AppDeleted,
    Detached,
}

/// The lifecycle customers see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Available,
    Attached,
    Released,
    Deleting,
    Deleted,
}

impl Lifecycle {
    /// The projection's and API's spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Attached => "attached",
            Self::Released => "released",
            Self::Deleting => "deleting",
            Self::Deleted => "deleted",
        }
    }
}
