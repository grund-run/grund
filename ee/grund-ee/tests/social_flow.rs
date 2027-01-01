mod social_support;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use grund_server::services::accounts::{AccountsState, RequestMeta, SignupForm, SignupOutcome};
use social_support::*;
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrations = false)]
async fn a_licensed_instance_offers_the_provider_and_a_new_identity_becomes_an_account(
    pool: PgPool,
) {
    let mock = Arc::new(Mutex::new(MockProvider {
        subject: Uuid::now_v7().to_string(),
        email: format!(
            "ada-{}@example.com",
            &Uuid::now_v7().simple().to_string()[24..]
        ),
        email_verified: true,
        ..Default::default()
    }));
    let issuer = start_provider(mock.clone()).await;
    let state = state_with(pool, &issuer, &[]).await;
    create_instance_owner(&state).await;
    let app = grund_server::web::router(state);
    let mut browser = Browser {
        app,
        cookies: Vec::new(),
    };

    let login = browser.send("GET", "/login", None).await;
    assert!(login.body.contains("Continue with Test SSO"));

    let callback = authorize(&mut browser, &mock).await;
    assert_eq!(
        (callback.status, callback.location.as_str()),
        (StatusCode::SEE_OTHER, "/auth/complete")
    );
    let complete = browser.send("GET", "/auth/complete", None).await;
    assert!(
        complete.body.contains("ada-lovelace"),
        "the provider's name is suggested"
    );
    let username = format!("ada-{}", &Uuid::now_v7().simple().to_string()[24..]);
    let done = browser
        .send(
            "POST",
            "/auth/complete",
            Some(format!("csrf={}&username={username}", csrf(&complete.body))),
        )
        .await;
    assert_eq!(
        (done.status, done.location.as_str()),
        (StatusCode::SEE_OTHER, "/")
    );
    assert!(browser.has_session());
    let landing = browser.send("GET", "/", None).await;
    assert_eq!(
        (landing.status, landing.location.as_str()),
        (StatusCode::SEE_OTHER, format!("/{username}").as_str()),
        "a new identity owns the organisation made for it"
    );
    let home = browser.send("GET", &landing.location, None).await;
    assert!(
        home.body
            .contains(&format!("<span class=\"org-switch-name\">{username}</span><span class=\"org-switch-role\">Owner</span>"))
    );

    let mut again = Browser {
        app: browser.app.clone(),
        cookies: Vec::new(),
    };
    let callback = authorize(&mut again, &mock).await;
    assert_eq!(
        (callback.status, callback.location.as_str()),
        (StatusCode::SEE_OTHER, "/"),
        "a linked identity signs straight in"
    );
    assert!(again.has_session());
}

#[sqlx::test(migrations = false)]
async fn an_identity_whose_address_has_an_account_links_only_with_that_accounts_password(
    pool: PgPool,
) {
    let email = format!(
        "grace-{}@example.com",
        &Uuid::now_v7().simple().to_string()[24..]
    );
    let mock = Arc::new(Mutex::new(MockProvider {
        subject: Uuid::now_v7().to_string(),
        email: email.clone(),
        email_verified: true,
        ..Default::default()
    }));
    let issuer = start_provider(mock.clone()).await;
    let mut state = state_with(pool, &issuer, &[]).await;
    create_instance_owner(&state).await;
    let meta = RequestMeta {
        request_id: Uuid::now_v7(),
        address: "127.0.0.1".into(),
    };
    let outcome = state
        .accounts()
        .sign_up(
            SignupForm {
                username: format!("grace-{}", &Uuid::now_v7().simple().to_string()[24..]),
                email: email.clone(),
                password: "graces own long password".into(),
            },
            &meta,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, SignupOutcome::Sent { .. }));
    Arc::make_mut(&mut state.config).signup.signup_mode =
        Some(grund_server::signup_approval::mode::SignupMode::Approval);
    let mut browser = Browser {
        app: grund_server::web::router(state),
        cookies: Vec::new(),
    };

    let callback = authorize(&mut browser, &mock).await;
    assert_eq!(
        (callback.status, callback.location.as_str()),
        (StatusCode::SEE_OTHER, "/auth/link")
    );
    assert!(
        !browser.has_session(),
        "an address match alone never signs in"
    );
    let link = browser.send("GET", "/auth/link", None).await;
    assert!(link.body.contains(&email));

    let wrong = browser
        .send(
            "POST",
            "/auth/link",
            Some(format!(
                "csrf={}&password=not+her+password",
                csrf(&link.body)
            )),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::OK);
    assert!(wrong.body.contains("That password is not right."));
    assert!(!browser.has_session());

    let right = browser
        .send(
            "POST",
            "/auth/link",
            Some(format!(
                "csrf={}&password=graces+own+long+password",
                csrf(&wrong.body)
            )),
        )
        .await;
    assert_eq!(
        (right.status, right.location.as_str()),
        (StatusCode::SEE_OTHER, "/")
    );
    assert!(browser.has_session());

    let replay = browser
        .send(
            "POST",
            "/auth/link",
            Some(format!(
                "csrf={}&password=graces+own+long+password",
                csrf(&wrong.body)
            )),
        )
        .await;
    assert_ne!(
        replay.status,
        StatusCode::SEE_OTHER,
        "a used flow links nothing again"
    );
}

#[sqlx::test(migrations = false)]
async fn an_unverified_address_or_a_foreign_state_is_refused_and_creates_nothing(pool: PgPool) {
    let mock = Arc::new(Mutex::new(MockProvider {
        subject: Uuid::now_v7().to_string(),
        email: "mallory@example.com".into(),
        email_verified: false,
        ..Default::default()
    }));
    let issuer = start_provider(mock.clone()).await;
    let app = grund_server::web::router(state_with(pool.clone(), &issuer, &[]).await);
    let mut browser = Browser {
        app: app.clone(),
        cookies: Vec::new(),
    };

    let callback = authorize(&mut browser, &mock).await;
    assert_eq!(callback.status, StatusCode::FORBIDDEN);
    assert!(
        callback
            .body
            .contains("has not verified your email address")
    );
    let accounts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM grund_account_emails WHERE email = 'mallory@example.com'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(accounts, 0);

    let mut victim = Browser {
        app,
        cookies: Vec::new(),
    };
    victim.send("GET", "/auth/oidc/start", None).await;
    let forged = victim
        .send(
            "GET",
            "/auth/oidc/callback?code=c0de&state=attackers-own-state-value-0000000",
            None,
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert!(forged.body.contains("did not start here"));
}
