use super::*;

#[test]
fn authoritative_entitlement_preserves_denial_and_unsigned_limit_boundaries() {
    assert_eq!(
        decode_hosted_entitlement(&serde_json::json!({"hostedEntitlement": {}})),
        Some(HostedEntitlement {
            enabled: false,
            provisional: false,
            max_machines: 0,
            max_vcpus: 0,
            max_memory_mib: 0
        }),
    );
    let expected = HostedEntitlement {
        enabled: true,
        provisional: false,
        max_machines: 1,
        max_vcpus: 2,
        max_memory_mib: 4096,
    };
    for memory in [serde_json::json!(4096), serde_json::json!("4096")] {
        assert_eq!(
            decode_hosted_entitlement(&serde_json::json!({
                "hostedEntitlement": {"enabled":true,"maxMachines":1,"maxVcpus":2,"maxMemoryMib":memory}
            })),
            Some(expected)
        );
    }
    for malformed in [
        serde_json::json!({"enabled":"true"}),
        serde_json::json!({"provisional":"true"}),
        serde_json::json!({"maxMachines":4294967296_u64}),
        serde_json::json!({"maxVcpus":-1}),
        serde_json::json!({"maxMemoryMib":"18446744073709551616"}),
        serde_json::json!({"maxMemoryMib":1.5}),
    ] {
        assert_eq!(
            decode_hosted_entitlement(&serde_json::json!({
                "hostedEntitlement": malformed,
            })),
            None
        );
    }
}

#[tokio::test]
async fn remote_absence_and_outage_never_become_the_unconfigured_allowance() {
    assert_eq!(
        Billing::Free
            .hosted_entitlement_now(Uuid::now_v7())
            .await
            .unwrap(),
        None
    );
    for (status, answer, expected) in [
        (
            axum::http::StatusCode::OK,
            serde_json::json!({"account":{
                "plan":"Free", "status":"ACCOUNT_STATUS_ACTIVE",
                "hostedEntitlementReason":"HOSTED_ENTITLEMENT_REASON_GRANTED"
            }}),
            None,
        ),
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({}),
            None,
        ),
        (
            axum::http::StatusCode::OK,
            serde_json::json!({"account":{
                "plan":"Free", "status":"ACCOUNT_STATUS_ACTIVE",
                "hostedEntitlement":{},
                "hostedEntitlementReason":"HOSTED_ENTITLEMENT_REASON_GRANTED"
            }}),
            Some(HostedEntitlement {
                enabled: false,
                provisional: false,
                max_machines: 0,
                max_vcpus: 0,
                max_memory_mib: 0,
            }),
        ),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new().route(
                    "/grund.billing.v1.BillingService/GetAccount",
                    axum::routing::post(move || async move { (status, axum::Json(answer)) }),
                ),
            )
            .await
            .unwrap();
        });
        let billing = Billing::new(&BillingArgs {
            billing_url: Some(url),
            billing_token: Some("local-test-token".into()),
            billing_epoch: Some(Uuid::from_u128(1)),
            ..Default::default()
        })
        .unwrap();
        let organisation = Uuid::now_v7();
        if status == axum::http::StatusCode::OK {
            let BillingView::Account(display) = billing.account_for_page(organisation).await else {
                panic!("display-only reason was not available");
            };
            assert_eq!(
                display.hosted_entitlement_reason,
                HostedEntitlementReason::Granted
            );
        }
        let actual = billing.hosted_entitlement_now(organisation).await;
        match expected {
            Some(expected) => assert_eq!(actual.unwrap(), Some(expected)),
            None => assert!(matches!(actual, Err(BillingError::Unavailable))),
        }
        server.abort();
    }
}

#[test]
fn an_old_refresh_cannot_replace_a_newer_account_observation() {
    let billing = Billing::new(&BillingArgs {
        billing_url: Some("http://127.0.0.1:1".into()),
        billing_token: Some("local-test-token".into()),
        billing_epoch: Some(Uuid::from_u128(1)),
        ..Default::default()
    })
    .unwrap();
    let Billing::Remote(remote) = &billing else {
        unreachable!()
    };
    let organisation = Uuid::now_v7();
    let now = Instant::now();
    let latest = view_from_response(&serde_json::json!({
        "account": {"plan":"Business", "status":"ACCOUNT_STATUS_ACTIVE"}
    }));
    remote.accounts.lock().insert(
        organisation,
        CachedAccount {
            view: Some(latest.clone()),
            fetched_at: Some(now),
            refresh_after: now + ACCOUNT_REFRESH,
            refreshing: Some(2),
        },
    );
    remote.finish_account_refresh(
        organisation,
        1,
        Ok(view_from_response(&serde_json::json!({
            "account": {"plan":"Homelab", "status":"ACCOUNT_STATUS_ACTIVE"}
        }))),
    );
    assert_eq!(billing.account(organisation), latest);
}

#[test]
fn a_refresh_completed_after_invalidation_does_not_recreate_or_panic() {
    let billing = Billing::new(&BillingArgs {
        billing_url: Some("http://127.0.0.1:1".into()),
        billing_token: Some("local-test-token".into()),
        billing_epoch: Some(Uuid::from_u128(1)),
        ..Default::default()
    })
    .unwrap();
    let Billing::Remote(remote) = &billing else {
        unreachable!()
    };
    let organisation = Uuid::now_v7();
    billing.invalidate_account(organisation);
    remote.finish_account_refresh(organisation, 1, Ok(BillingView::Free));
    assert!(!remote.accounts.lock().contains_key(&organisation));
}

#[test]
fn incomplete_and_paused_payments_remain_observable_without_claiming_active() {
    for status in ["ACCOUNT_STATUS_INCOMPLETE", "ACCOUNT_STATUS_PAUSED"] {
        let response = serde_json::json!({
            "account": {"plan": "Pro", "status": status}
        });
        assert!(
            matches!(view_from_response(&response), BillingView::Account(_)),
            "{status} must remain visible so owners can repair payment"
        );
    }
}

#[test]
fn account_decoder_preserves_observed_usage_and_omits_missing_history() {
    let response = serde_json::json!({
        "account": {
            "plan": "Homelab",
            "status": "ACCOUNT_STATUS_ACTIVE",
            "periodStart": "2026-09-01T00:00:00Z",
            "periodEnd": "2026-10-01T00:00:00Z",
            "cancelAtPeriodEnd": true,
            "usage": {
                "machinesBilled": 2,
                "machineHours": "59",
                "sampledHours": "30",
                "expectedHours": "31",
                "estimatedAmountCents": "0",
                "firstMachineCreditCents": "300"
            },
            "invoices": [{
                "id": "8d6c5ad1-8918-4d69-b8bd-884cae887fad",
                "date": "2026-09-01T00:00:00Z",
                "amountCents": "300",
                "currency": "eur",
                "status": "paid",
                "documentAvailable": true
            }]
        }
    });
    let BillingView::Account(details) = view_from_response(&response) else {
        panic!("observed account should remain available");
    };
    assert!(details.cancel_at_period_end);
    let usage = details.usage.as_ref().expect("known period has usage");
    assert_eq!(usage.machine_hours, 59);
    assert_eq!(usage.sampled_hours, 30);
    assert_eq!(usage.expected_hours, 31);
    assert_eq!(usage.estimated_amount_cents, Some(0));
    assert_eq!(usage.first_machine_credit_cents, 300);
    assert_eq!(details.invoices[0].amount_cents, 300);
    assert!(details.invoices[0].document_available);

    let legacy = serde_json::json!({
        "account": {"plan": "Homelab", "status": "ACCOUNT_STATUS_ACTIVE"}
    });
    let BillingView::Account(details) = view_from_response(&legacy) else {
        panic!("older billing backend should still have an account");
    };
    assert!(details.usage.is_none());
    assert!(details.invoices.is_empty());
    assert!(details.period_end.is_none());
}

#[test]
fn rental_hour_availability_distinguishes_zero_unknown_and_malformed_counts() {
    let decode = |mut rental: serde_json::Value| {
        rental["rentalId"] = serde_json::json!("018d7820-0000-7000-8000-000000000001");
        rental["size"] = serde_json::json!("small");
        rental["status"] = serde_json::json!("active");
        let BillingView::Account(details) = view_from_response(&serde_json::json!({
            "account": {"plan":"Free","status":"ACCOUNT_STATUS_ACTIVE","rentals":[rental]}
        })) else {
            panic!("rental account is unavailable");
        };
        details.rentals.first().unwrap().completed_hours
    };
    assert_eq!(
        decode(serde_json::json!({"completedHoursAvailable":true})),
        Some(0)
    );
    assert_eq!(decode(serde_json::json!({})), None);
    assert_eq!(
        decode(serde_json::json!({"completedHoursAvailable":true,"completedHours":"invalid"})),
        None
    );
}

#[test]
fn capacity_allocations_and_payment_setup_decode_with_old_backends_defaulting_off() {
    let BillingView::Account(details) = view_from_response(&serde_json::json!({
        "account": {"plan":"Free","status":"ACCOUNT_STATUS_ACTIVE","paymentSetUp":true,
            "rentals":[{"rentalId":"018d7820-0000-7000-8000-000000000002","size":"medium",
                "status":"active","capacity":true,"estimatedAmountCents":"123","machineCreated":true}]}
    })) else {
        panic!("capacity account is unavailable");
    };
    assert!(details.payment_set_up);
    let rental = &details.rentals[0];
    assert!(rental.capacity && rental.machine_created);
    assert_eq!(rental.estimated_amount_cents, 123);

    let BillingView::Account(old) = view_from_response(&serde_json::json!({
        "account": {"plan":"Free","status":"ACCOUNT_STATUS_ACTIVE",
            "rentals":[{"rentalId":"018d7820-0000-7000-8000-000000000003","size":"small","status":"active"}]}
    })) else {
        panic!("older billing backend should still have an account");
    };
    assert!(!old.payment_set_up && !old.rentals[0].capacity);
}
