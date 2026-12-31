mod social_support;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use grund_server::signup_approval::requests::{Decision, Requests};
use social_support::*;
use sqlx::PgPool;
use uuid::Uuid;

fn mock() -> Arc<Mutex<MockProvider>> {
    let suffix = &Uuid::now_v7().simple().to_string()[24..];
    Arc::new(Mutex::new(MockProvider {
        subject: Uuid::now_v7().to_string(),
        email: format!("lin-{suffix}@example.com"),
        email_verified: true,
        ..Default::default()
    }))
}

async fn sign_up(browser: &mut Browser, mock: &Arc<Mutex<MockProvider>>, username: &str) -> Page {
    let callback = authorize(browser, mock).await;
    assert_eq!(callback.location, "/auth/complete");
    let complete = browser.send("GET", "/auth/complete", None).await;
    let form = format!("csrf={}&username={username}", csrf(&complete.body));
    browser.send("POST", "/auth/complete", Some(form)).await
}

#[sqlx::test(migrations = false)]
async fn a_social_sign_up_waits_for_an_admin_before_it_signs_in(pool: PgPool) {
    let mock = mock();
    let issuer = start_provider(mock.clone()).await;
    let state = state_with(pool.clone(), &issuer, &["--signup-mode", "approval"]).await;
    create_instance_owner(&state).await;
    let billing = state.config.billing.clone();
    let app = grund_server::web::router(state);
    let mut browser = Browser {
        app,
        cookies: Vec::new(),
    };
    let username = format!("lin-{}", &Uuid::now_v7().simple().to_string()[24..]);

    let done = sign_up(&mut browser, &mock, &username).await;
    assert_eq!(
        done.status,
        StatusCode::OK,
        "{} {}",
        done.location,
        done.body
    );
    assert!(
        done.body.contains("has not accepted your sign-up"),
        "{}",
        done.body
    );
    assert!(!browser.has_session());
    let again = authorize(&mut browser, &mock).await;
    assert!(again.body.contains("has not accepted your sign-up"));
    assert!(!browser.has_session(), "a linked identity still waits");

    let requests = Requests::new(pool.clone(), &billing);
    assert_eq!(
        requests.accept(&username, None).await.unwrap(),
        Decision::Done
    );
    let queued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM grund_outbox WHERE kind = 'auth.signup_accepted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(queued, 1, "acceptance queues the mail");
    let signed_in = authorize(&mut browser, &mock).await;
    assert_eq!(
        (signed_in.status, signed_in.location.as_str()),
        (StatusCode::SEE_OTHER, "/")
    );
    assert!(browser.has_session());
}

#[sqlx::test(migrations = false)]
async fn closed_sign_up_creates_no_social_account(pool: PgPool) {
    let mock = mock();
    let issuer = start_provider(mock.clone()).await;
    let state = state_with(pool.clone(), &issuer, &["--signup-mode", "closed"]).await;
    create_instance_owner(&state).await;
    let app = grund_server::web::router(state);
    let mut browser = Browser {
        app,
        cookies: Vec::new(),
    };

    let done = sign_up(&mut browser, &mock, "closed-lin").await;
    assert!(done.body.contains("invite-only"), "{}", done.body);
    assert!(!browser.has_session());
    let accounts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM grund_accounts WHERE username = 'closed-lin'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(accounts, 0);
}
