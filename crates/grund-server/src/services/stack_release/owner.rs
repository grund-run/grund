//! Who owns a declaratively released stack (design §4), and the request key a
//! release intent is replayed by.

use grund_store::stack_owners::Owner;
use uuid::Uuid;

use super::ReleaseError;

/// The Forest release a declarative deploy comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseOwner {
    pub forest_organisation: String,
    pub project: String,
    pub destination: String,
    pub release: String,
    pub commit: String,
    /// Whether the stack is deleted once it leaves the destination's inventory.
    pub prune: bool,
}

fn printable(field: &str, value: &str, max: usize, required: bool) -> Result<(), ReleaseError> {
    let fits = value.len() <= max && value.bytes().all(|b| b.is_ascii_graphic());
    if !fits || required && value.is_empty() {
        let need = if required { "1" } else { "0" };
        return Err(ReleaseError::Invalid(format!(
            "owner.{field} must be {need}–{max} printable ASCII characters without spaces"
        )));
    }
    Ok(())
}

impl ReleaseOwner {
    /// Refuses owner fields the store cannot hold or a key cannot carry.
    pub fn validate(&self) -> Result<(), ReleaseError> {
        printable("forest_organisation", &self.forest_organisation, 128, true)?;
        printable("project", &self.project, 128, true)?;
        printable("destination", &self.destination, 100, true)?;
        printable("release", &self.release, 128, false)?;
        printable("commit", &self.commit, 128, false)
    }

    /// `forest:<destination>:<intent>`: one key per release intent, so the
    /// same intent replays. An intent that already carries the prefix is kept.
    pub fn request_key(&self, intent: &str) -> Result<String, ReleaseError> {
        self.validate()?;
        let prefix = format!("forest:{}:", self.destination);
        let key = if intent.starts_with(&prefix) {
            intent.to_owned()
        } else {
            format!("{prefix}{intent}")
        };
        if intent.is_empty() || key.len() > 128 || !key.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(ReleaseError::Invalid(
                "idempotency_key: forest:<destination>:<intent> must be 1–128 printable ASCII bytes"
                    .into(),
            ));
        }
        Ok(key)
    }

    /// Whether `owner` is this release's owner: forest organisation, project
    /// and destination; the release and commit change with every release.
    pub fn owns(&self, owner: &Owner) -> bool {
        owner.forest_organisation == self.forest_organisation
            && owner.project == self.project
            && owner.destination == self.destination
    }

    /// The stored owner row for `stack_id`.
    pub fn row(&self, stack_id: Uuid, adopted: bool) -> Owner {
        Owner {
            stack_id,
            forest_organisation: self.forest_organisation.clone(),
            project: self.project.clone(),
            destination: self.destination.clone(),
            release_name: self.release.clone(),
            commit_sha: self.commit.clone(),
            adopted,
            prune: self.prune,
        }
    }

    /// Refuses a release of `stack` when another owner recorded it.
    pub fn admit(&self, stack: &str, owner: Option<&Owner>) -> Result<(), ReleaseError> {
        match owner {
            Some(owner) if !self.owns(owner) => Err(ReleaseError::ForeignOwner(format!(
                "stack {stack} is managed by Forest {}/{} (destination {}); \
                 a release from {}/{} (destination {}) cannot change it",
                owner.forest_organisation,
                owner.project,
                owner.destination,
                self.forest_organisation,
                self.project,
                self.destination,
            ))),
            _ => Ok(()),
        }
    }
}
