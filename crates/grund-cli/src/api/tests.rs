use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};

use super::*;

#[test]
fn an_absent_hosted_service_is_not_a_generic_rpc_failure() {
    let error = refusal(
        "grund.machine.v1.HostedMachineService/ListHostedOffers",
        501,
        br#"{"code":"unimplemented","message":"unknown service"}"#,
    );
    assert_eq!(error.code, Code::Unavailable);
    assert_eq!(error.reason, "hosted_service_required");
    assert!(error.rpc.is_empty());
}

#[test]
fn a_connect_error_becomes_a_code_with_its_reason() {
    let reason = STANDARD_NO_PAD.encode([
        0x0a, 0x0a, b'n', b'a', b'm', b'e', b'_', b't', b'a', b'k', b'e', b'n',
    ]);
    let body = serde_json::json!({
        "code": "failed_precondition",
        "message": "an app has that name",
        "details": [{"type": "grund.app.v1.ErrorReason", "value": reason}],
    });
    let error = refusal(
        "grund.app.v1.AppService/CreateApp",
        400,
        body.to_string().as_bytes(),
    );
    assert_eq!(error.code, Code::Conflict);
    assert_eq!(error.reason, "name_taken");
    assert_eq!(error.rpc, "grund.app.v1.AppService/CreateApp");
}

#[test]
fn an_answer_that_is_not_connect_says_so() {
    let error = refusal("x/y", 502, b"<html>bad gateway</html>");
    assert_eq!(error.code, Code::Unavailable);
    assert!(error.hint.contains("grund instance"));
}
