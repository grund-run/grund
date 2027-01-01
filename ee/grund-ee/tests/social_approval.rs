mod social_support;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use grund_server::signup_approval::{
    mode::SignupMode,
    requests::{Decision, Requests},
};
use grund_store::signup_requests;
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
async fn new_social_accounts_need_approval_at_callback_and_completion(pool: PgPool) {
    let mock = mock();
    let email = mock.lock().unwrap().email.clone();
    mock.lock().unwrap().email = email.to_uppercase();
    let issuer = start_provider(mock.clone()).await;
    let mut state = state_with(pool.clone(), &issuer, &[]).await;
    create_instance_owner(&state).await;
    let mut browser = Browser {
        app: grund_server::web::router(state.clone()),
        cookies: Vec::new(),
    };
    let callback = authorize(&mut browser, &mock).await;
    assert_eq!(callback.location, "/auth/complete");
    let complete = browser.send("GET", "/auth/complete", None).await;
    Arc::make_mut(&mut state.config).signup.signup_mode = Some(SignupMode::Approval);
    browser.app = grund_server::web::router(state.clone());
    let form = format!("csrf={}&username=lin", csrf(&complete.body));
    let denied = browser.send("POST", "/auth/complete", Some(form)).await;
    assert_eq!(denied.location, "/signup");
    assert!(!browser.has_session());
    assert_eq!(authorize(&mut browser, &mock).await.location, "/signup");
    assert!(signup_requests::pending(&pool).await.unwrap().is_empty());
    assert!(signup_requests::request(&pool, &email).await.unwrap());
    assert_eq!(authorize(&mut browser, &mock).await.location, "/signup");
    assert!(signup_requests::accept(&pool, &email).await.unwrap());
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM grund_accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(accounts, 1, "only the owner exists before registration");
    let done = sign_up(&mut browser, &mock, "lin").await;
    assert_eq!(
        (done.status, done.location.as_str()),
        (StatusCode::SEE_OTHER, "/")
    );
    assert!(browser.has_session());
    let queued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM grund_outbox WHERE kind = 'auth.signup_accepted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(queued, 0, "allowing an email does not queue mail");
    Arc::make_mut(&mut state.config).signup.signup_mode = Some(SignupMode::Closed);
    let mut returning = Browser {
        app: grund_server::web::router(state),
        cookies: Vec::new(),
    };
    assert_eq!(authorize(&mut returning, &mock).await.location, "/");
    assert!(returning.has_session());
}

#[sqlx::test(migrations = false)]
async fn legacy_waiting_accounts_keep_their_review_and_verification_flow(pool: PgPool) {
    use grund_domain::account::AccountCommand;
    use grund_server::services::accounts::{
        AccountsState, LoginOutcome, RequestMeta, SignupForm, SignupOutcome,
    };
    use grund_store::{accounts, work::Work};

    let issuer = start_provider(mock()).await;
    let mut state = state_with(pool.clone(), &issuer, &[]).await;
    create_instance_owner(&state).await;
    let password = "a long enough password here";
    let meta = RequestMeta {
        request_id: Uuid::now_v7(),
        address: "127.0.0.1".into(),
    };
    // Reproduce the old registered + approval-requested streams, not just
    // the SQL flags. Both decisions must still work after an upgrade.
    for username in ["legacy-allow", "legacy-deny"] {
        let form = SignupForm {
            username: username.into(),
            email: format!("{username}@example.com"),
            password: password.into(),
        };
        let outcome = state.accounts().sign_up(form, &meta).await.unwrap();
        assert!(matches!(outcome, SignupOutcome::Sent { .. }));
        let record = accounts::login_record(&pool, accounts::Lookup::Username(username))
            .await
            .unwrap()
            .unwrap();
        let mut work = Work::begin(&state.events, Uuid::now_v7(), "signup")
            .await
            .unwrap();
        let request = AccountCommand::RequestApproval {
            at: chrono::Utc::now(),
        };
        work.account(record.account_id, request).await.unwrap();
        work.commit().await.unwrap();
    }
    Arc::make_mut(&mut state.config).signup.signup_mode = Some(SignupMode::Approval);
    let requests = Requests::new(pool.clone(), &state.config.billing);
    assert_eq!(requests.waiting().await.unwrap().len(), 2);
    let login = state
        .accounts()
        .log_in("legacy-allow", password, &meta)
        .await
        .unwrap();
    assert!(matches!(login, LoginOutcome::AwaitingApproval));
    assert_eq!(
        requests.reject("legacy-deny").await.unwrap(),
        Decision::Done
    );
    assert!(
        !accounts::username_taken(&pool, "legacy-deny")
            .await
            .unwrap()
    );
    assert_eq!(
        requests.accept("legacy-allow", None).await.unwrap(),
        Decision::Done
    );
    assert_eq!(
        requests.accept("legacy-allow", None).await.unwrap(),
        Decision::NotWaiting
    );
    let queued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM grund_outbox WHERE kind = 'auth.signup_accepted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(queued, 1);
    let login = state
        .accounts()
        .log_in("legacy-allow", password, &meta)
        .await
        .unwrap();
    assert!(matches!(login, LoginOutcome::Unverified));
    assert!(requests.waiting().await.unwrap().is_empty());
    assert!(signup_requests::pending(&pool).await.unwrap().is_empty());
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
