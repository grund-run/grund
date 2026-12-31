//! Who `grund.secret.v1.SecretService` answers and how: the calling member,
//! a refusal as a Connect error with its stable reason, and a secret's
//! metadata as a message.

use buffa::MessageField;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::{ConnectError, ErrorDetail};
use grund_proto::grund::secret::v1::{self as proto, ErrorReason};
use grund_store::organisation_secrets::Metadata;

use connectrpc::RequestContext;
use grund_store::organisations::Membership;
use uuid::Uuid;

use crate::{
    api::principal,
    services::{OrganisationsState, org_secrets::Refusal},
    state::State,
};

/// The calling account and its membership of `slug`. An app-limited token
/// is refused; an organisation the caller cannot reach is not found.
pub async fn member(
    state: &State,
    ctx: &RequestContext,
    slug: &str,
) -> Result<(Uuid, Membership), ConnectError> {
    let caller = principal(ctx)?;
    if caller.apps.is_some() {
        return Err(ConnectError::permission_denied(
            "an app-limited token cannot use organisation secrets",
        ));
    }
    let membership = state
        .organisations()
        .membership(slug, caller.account_id)
        .await;
    let membership = membership
        .map_err(internal)?
        .filter(|m| caller.reaches(m.organisation_id))
        .ok_or_else(|| ConnectError::not_found("no such organisation"))?;
    Ok((caller.account_id, membership))
}

pub fn internal(error: impl std::fmt::Display) -> ConnectError {
    tracing::error!(error = %error, "secret API call failed");
    ConnectError::internal("grund could not finish that")
}

pub fn reason(error: ConnectError, reason: &str) -> ConnectError {
    let detail = ErrorReason {
        reason: reason.to_string(),
        ..Default::default()
    };
    error.with_detail(ErrorDetail::from_message(
        "grund.secret.v1.ErrorReason",
        &detail,
    ))
}

pub fn refused(refusal: Refusal) -> ConnectError {
    match refusal {
        Refusal::NotAllowed => ConnectError::permission_denied(
            "only owners and admins change an organisation's secrets",
        ),
        Refusal::Invalid { field, problem } => reason(
            ConnectError::invalid_argument(problem),
            &format!("{field}_invalid"),
        ),
        Refusal::NotFound => ConnectError::not_found("no such secret"),
        Refusal::InUse => reason(
            ConnectError::failed_precondition("a live release references this secret"),
            "secret_in_use",
        ),
        Refusal::Taken => reason(
            ConnectError::already_exists("the organisation has a secret by that name"),
            "name_taken",
        ),
    }
}

pub fn answer<T>(outcome: anyhow::Result<Result<T, Refusal>>) -> Result<T, ConnectError> {
    outcome.map_err(internal)?.map_err(refused)
}

pub fn secret_message(metadata: Metadata) -> proto::Secret {
    let at = metadata.created_at;
    proto::Secret {
        name: metadata.name,
        version: metadata.version.max(0) as u32,
        updated_at: MessageField::from(Timestamp::from_unix(
            at.timestamp(),
            at.timestamp_subsec_nanos() as i32,
        )),
        updated_by: metadata.created_by.unwrap_or_default(),
        ..Default::default()
    }
}
