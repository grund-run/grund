use uuid::Uuid;

use super::*;

#[test]
fn stack_ownership_refusals_are_typed_preconditions_with_the_owning_identity() {
    let stack_id = Uuid::from_u128(42);
    let error = failed(VolumesError::StackOwned { stack_id });
    assert_eq!(error.code, connectrpc::ErrorCode::FailedPrecondition);
    assert!(
        error
            .message
            .as_deref()
            .unwrap()
            .contains(&stack_id.to_string())
    );
    let expected = connectrpc::ErrorDetail::from_message(
        "grund.app.v1.ErrorReason",
        &grund_proto::grund::app::v1::ErrorReason {
            reason: "stack_owned".into(),
            ..Default::default()
        },
    );
    assert_eq!(error.details.len(), 1);
    assert_eq!(error.details[0].type_url, expected.type_url);
    assert_eq!(error.details[0].value, expected.value);
}

#[test]
fn a_claimed_volume_is_a_precondition_naming_its_claim() {
    let error = failed(VolumesError::Claimed {
        holder: "service db of stack shop".into(),
    });
    assert_eq!(error.code, connectrpc::ErrorCode::FailedPrecondition);
    let message = error.message.unwrap_or_default();
    assert!(message.contains("service db of stack shop"), "{message}");
}
