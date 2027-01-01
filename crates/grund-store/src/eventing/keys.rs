use mire::import::{FirstEvent, KeyMap};
use mire::routing::PartitionKey;
use uuid::Uuid;

pub(super) struct Grund;

fn id(value: &str) -> Option<Uuid> {
    Uuid::parse_str(value).ok().filter(|id| !id.is_nil())
}

impl KeyMap for Grund {
    fn partition_key(&self, first: &FirstEvent<'_>) -> Option<PartitionKey> {
        let local = first
            .stream_id
            .strip_prefix(first.category)?
            .strip_prefix('-')?;
        if local.is_empty() {
            return None;
        }
        let owner = |pointer| id(first.data.pointer(pointer)?.as_str()?);
        let kind = if first.category == "organisation-deletion" {
            first.event_type.strip_prefix("saga.")?
        } else {
            first
                .event_type
                .strip_prefix(first.category)?
                .strip_prefix('.')?
        };
        let org = match (first.category, kind) {
            ("grund-organisation", "created") => id(local)?,
            ("grund-account", "registered")
            | ("grund-app" | "grund-stack", "created")
            | ("grund-custom-domain", "added")
            | ("grund-volume", "requested")
            | ("grund-hosted-demand", "admission-recorded") => owner("/organisation_id")?,
            ("grund-hosted-override", "access-set") => {
                let org = owner("/organisation_id")?;
                if id(local)? != org {
                    return None;
                }
                org
            }
            ("grund-machine", "registered") => match first.data.get("pool")?.as_str()? {
                "organisation" => owner("/organisation_id")?,
                "management"
                    if first
                        .data
                        .get("organisation_id")
                        .is_none_or(|v| v.is_null()) =>
                {
                    return PartitionKey::new(format!("machine:{}", id(local)?)).ok();
                }
                _ => return None,
            },
            ("grund-run", "requested") => owner("/request/organisation_id")?,
            ("organisation-deletion", "started") => owner("/state/organisation_id")?,
            ("grund-hosted-claim", "requested" | "adopted") => {
                if id(local)? != owner("/reservation/order_id")? {
                    return None;
                }
                owner("/reservation/organisation_id")?
            }
            ("grund-hosted-machine-lease", "reserved") => {
                if id(local)? != owner("/reservation/lease_id")? {
                    return None;
                }
                owner("/reservation/organisation_id")?
            }
            ("grund-hosted-volume-operation", "reserved") => owner("/reservation/organisation_id")?,
            ("grund-hosted-volume-snapshot" | "grund-hosted-volume-restore", "reserved") => {
                let org = if first.category == "grund-hosted-volume-snapshot" {
                    owner("/key/organisation_id")?
                } else {
                    owner("/reservation/key/organisation_id")?
                };
                if id(local.split_once('/')?.0)? != org {
                    return None;
                }
                org
            }
            ("grund-agent-updates", "initialized")
            | ("grund-hosted-invitation", "created")
            | ("grund-hosted-usage-report", "reported") => {
                return PartitionKey::new(first.stream_id).ok();
            }
            _ => return None,
        };
        PartitionKey::new(format!("organisation:{org}")).ok()
    }
}
