use super::*;

#[test]
fn a_connect_error_keeps_its_code_and_message() {
    let refusal = Refusal::parse(
        400,
        br#"{"code":"failed_precondition","message":"Stripe own-machine plans are deferred"}"#,
    );
    assert_eq!(refusal.code, "failed_precondition");
    assert_eq!(refusal.message, "Stripe own-machine plans are deferred");
    assert!(refusal.is_permanent());
    assert_eq!(
        refusal.to_string(),
        "failed_precondition: Stripe own-machine plans are deferred"
    );
}

#[test]
fn a_body_that_is_not_a_connect_error_falls_back_to_the_status() {
    let refusal = Refusal::parse(503, b"<html>upstream down</html>");
    assert_eq!(refusal.code, "unavailable");
    assert_eq!(refusal.message, "");
    assert!(!refusal.is_permanent());
    assert_eq!(refusal.to_string(), "unavailable (status 503)");
    assert_eq!(Refusal::parse(418, b"").code, "unknown");
}

#[test]
fn an_unexpected_code_is_not_trusted() {
    let refusal = Refusal::parse(404, br#"{"code":"Not Found\n","message":"x"}"#);
    assert_eq!(refusal.code, "not_found");
}

#[test]
fn messages_lose_control_characters_and_are_bounded() {
    let long = "é".repeat(400);
    let body = serde_json::json!({"code": "invalid_argument", "message": long}).to_string();
    let refusal = Refusal::parse(400, body.as_bytes());
    assert!(refusal.message.len() <= 300);
    assert!(refusal.message.chars().all(|c| c == 'é'));

    let body = serde_json::json!({"code": "invalid_argument", "message": "a\r\nb\u{1b}[31m"});
    let refusal = Refusal::parse(400, body.to_string().as_bytes());
    assert_eq!(refusal.message, "a  b [31m");
}

#[tokio::test]
async fn a_billing_request_passes_the_refusal_through_instead_of_unavailable() {
    use crate::{
        config::BillingArgs,
        services::billing::{Billing, BillingError},
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let answer = serde_json::json!({"code": "failed_precondition", "message": "no plan"});
        let route = axum::routing::post(move || async move {
            (axum::http::StatusCode::BAD_REQUEST, axum::Json(answer))
        });
        let app = axum::Router::new().route(
            "/grund.billing.v1.BillingService/ResolveProviderCommand",
            route,
        );
        axum::serve(listener, app).await.unwrap();
    });
    let billing = Billing::new(&BillingArgs {
        billing_url: Some(url),
        billing_token: Some("local-test-token".into()),
        billing_epoch: Some(uuid::Uuid::from_u128(1)),
        ..Default::default()
    })
    .unwrap();
    let error = billing
        .request("ResolveProviderCommand", &serde_json::json!({}))
        .await
        .unwrap_err();
    let BillingError::Refused(refusal) = error else {
        panic!("expected the billing refusal, got {error}");
    };
    assert_eq!(
        (refusal.status, refusal.code.as_str()),
        (400, "failed_precondition")
    );
    assert_eq!(refusal.message, "no plan");
    server.abort();
}
