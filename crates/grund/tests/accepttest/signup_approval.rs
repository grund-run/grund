use crate::accepttest::fixtures::{mail_count, testcase_configured};

#[tokio::test]
async fn switching_to_approval_preserves_old_links_and_resends_without_allowlisting()
-> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let original = given.an_unconfirmed_account().await?;
    let resend = given.an_unconfirmed_account().await?;
    let old_link = when
        .the_mailed_link(&original.email, "Confirm your email", "/verify?token=")
        .await?;
    when.the_mailed_link(&resend.email, "Confirm your email", "/verify?token=")
        .await?;
    let fixture = &given.testcase.fixture;
    fixture
        .restart_with(&[
            ("GRUND_SIGNUP_MODE", "approval"),
            ("GRUND_UNVERIFIED_ACCOUNT_TTL", "0"),
        ])
        .await?;
    when.visiting("/signup").await?;
    then.status(200)?.body_contains("Request access")?;
    when.submitting_on_current_page("/signup", &[("email", &resend.email)])
        .await?;
    then.status(200)?.body_contains("Request received")?;
    when.signing_in(&resend.username, &resend.password).await?;
    then.status(200)?
        .body_contains("Confirm your email first")?
        .sets_no_session_cookie()?;
    let new_link = when
        .the_newest_of_mailed_links(&resend.email, "Confirm your email", "/verify?token=", 2)
        .await?;
    for (account, link) in [(original, old_link), (resend, new_link)] {
        let (guest, visit, check) = given.testcase.another_browser();
        visit.visiting(&link).await?;
        visit
            .submitting_on_current_page("/verify", &[("token", &guest.last_token()?)])
            .await?;
        check
            .status(200)?
            .body_contains("Your email is confirmed")?;
        visit
            .signing_in(&account.username, &account.password)
            .await?;
        check.redirects_to("/")?;
    }
    let requests = "SELECT count(*) FROM grund_signup_requests";
    anyhow::ensure!(fixture.count(requests).await? == 0);
    Ok(())
}

#[tokio::test]
async fn approval_only_allows_the_requested_address_to_begin_normal_signup() -> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_MODE", "approval")]).await?
    else {
        return Ok(());
    };
    given.ensure_first_owner().await?;
    let fixture = &given.testcase.fixture;
    let username = given.a_fresh_name("approved");
    let email = format!("{username}@accept.test");
    let password = "a long enough password here";
    let accounts = "SELECT count(*) FROM grund_accounts";
    let orgs = "SELECT count(*) FROM grund_organisations";
    let before = (fixture.count(accounts).await?, fixture.count(orgs).await?);
    when.visiting("/signup").await?;
    then.status(200)?
        .body_contains("Request access")?
        .body_lacks("name=\"username\"")?
        .body_lacks("name=\"password\"")?;
    when.submitting_on_current_page("/signup", &[("email", &email.to_uppercase())])
        .await?;
    then.status(200)?
        .body_contains("Request received")?
        .sets_no_session_cookie()?;
    when.signing_up(&username, &email, password).await?;
    then.status(200)?.body_contains("Request received")?;
    let pending = "SELECT count(*) FROM grund_signup_requests WHERE accepted_at IS NULL";
    anyhow::ensure!(fixture.count(pending).await? == 1);
    let accept = fixture
        .running(&["account-admin", "requests", "accept", &email])
        .await?;
    anyhow::ensure!(accept.success, "{}", accept.stderr);
    anyhow::ensure!(fixture.count(pending).await? == 0);
    when.visiting("/signup").await?;
    when.submitting_on_current_page("/signup", &[("email", &email)])
        .await?;
    then.status(200)?
        .body_contains("name=\"username\"")?
        .body_contains("name=\"password\"")?
        .sets_no_session_cookie()?;
    let other = format!("{username}+other@accept.test");
    when.submitting_on_current_page(
        "/signup",
        &[
            ("username", &username),
            ("email", &other),
            ("password", password),
        ],
    )
    .await?;
    then.status(200)?.body_contains("Request received")?;
    anyhow::ensure!(fixture.count(accounts).await? == before.0);
    anyhow::ensure!(fixture.count(orgs).await? == before.1);
    anyhow::ensure!(mail_count(&given, &email).await? == 0);
    anyhow::ensure!(mail_count(&given, &other).await? == 0);
    when.signing_up(&username, &email, password).await?;
    then.redirects_to("/signup/sent")?
        .sets_no_session_cookie()?;
    let link = when
        .the_mailed_link(&email, "Confirm your email", "/verify?token=")
        .await?;
    anyhow::ensure!(fixture.count(accounts).await? == before.0 + 1);
    when.signing_in(&username, password).await?;
    then.status(200)?
        .body_contains("Confirm your email first")?
        .sets_no_session_cookie()?;
    when.visiting(&link).await?;
    when.submitting_on_current_page("/verify", &[("token", &given.last_token()?)])
        .await?;
    then.status(200)?.body_contains("Your email is confirmed")?;
    when.signing_in(&username, password).await?;
    then.redirects_to("/")?;
    Ok(())
}

#[tokio::test]
async fn invalid_blocked_and_bot_addresses_never_enter_review() -> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_MODE", "approval")]).await?
    else {
        return Ok(());
    };
    given.ensure_first_owner().await?;
    for email in ["not an email", "spam@mailinator.com"] {
        when.visiting("/signup").await?;
        when.submitting_on_current_page("/signup", &[("email", email)])
            .await?;
        then.status(422)?.body_lacks("name=\"password\"")?;
    }
    when.visiting("/signup").await?;
    when.submitting_on_current_page(
        "/signup",
        &[("email", "bot@accept.test"), ("website", "spam")],
    )
    .await?;
    then.redirects_to("/signup/sent")?;
    let requests = "SELECT count(*) FROM grund_signup_requests";
    anyhow::ensure!(given.testcase.fixture.count(requests).await? == 0);
    Ok(())
}

#[tokio::test]
async fn operator_lists_pending_and_accepts_only_requested_addresses() -> anyhow::Result<()> {
    let Some((given, _, _)) = testcase_configured(&[("GRUND_SIGNUP_MODE", "approval")]).await?
    else {
        return Ok(());
    };
    let fixture = &given.testcase.fixture;
    fixture
        .sql(
            "INSERT INTO grund_signup_requests (email_normalized) VALUES \
             ('zoe@example.test'), ('ada@example.test')",
        )
        .await?;
    let list = ["account-admin", "requests", "list"];
    let pending = fixture.running(&list).await?;
    anyhow::ensure!(pending.success, "list failed: {}", pending.stderr);
    assert_eq!(pending.stdout.trim(), "ada@example.test\nzoe@example.test");

    for (email, reason) in [
        ("unknown@example.test", "no signup request"),
        ("not-an-address", "enter an email address"),
    ] {
        let refused = fixture
            .running(&["account-admin", "requests", "accept", email])
            .await?;
        anyhow::ensure!(
            !refused.success && refused.stderr.contains(reason),
            "{}",
            refused.stderr
        );
        assert!(!refused.stdout.contains(email) && !refused.stderr.contains(email));
    }
    for email in [" Ada@Example.TEST ", "ada@example.test"] {
        let accepted = fixture
            .running(&["account-admin", "requests", "accept", email])
            .await?;
        anyhow::ensure!(accepted.success, "accept failed: {}", accepted.stderr);
        assert!(!accepted.stdout.to_lowercase().contains("ada@example.test"));
        assert!(!accepted.stderr.to_lowercase().contains("ada@example.test"));
        let approved = fixture
            .count(
                "SELECT count(*) FROM grund_signup_requests \
                 WHERE email_normalized = 'ada@example.test' AND accepted_at IS NOT NULL",
            )
            .await?;
        assert_eq!(approved, 1);
    }
    let remaining = fixture.running(&list).await?;
    anyhow::ensure!(remaining.success, "list failed: {}", remaining.stderr);
    assert_eq!(remaining.stdout.trim(), "zoe@example.test");
    let total = fixture
        .count("SELECT count(*) FROM grund_signup_requests")
        .await?;
    assert_eq!(total, 2);
    Ok(())
}

#[tokio::test]
async fn admins_can_allow_or_dismiss_email_requests_without_registering_anyone()
-> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_MODE", "approval")]).await?
    else {
        return Ok(());
    };
    given.the_owner().await?;
    let (visitor, guest, answer) = given.testcase.another_browser();
    let fixture = &given.testcase.fixture;
    let accounts = "SELECT count(*) FROM grund_accounts";
    let before = fixture.count(accounts).await?;
    let page = "/settings/signup-requests";
    for (action, done) in [("reject", "dismissed"), ("accept", "allowed")] {
        let username = given.a_fresh_name("review");
        let email = format!("{username}@accept.test");
        guest
            .submitting("/signup", "/signup", &[("email", &email)])
            .await?;
        answer.status(200)?.body_contains("Request received")?;
        when.visiting(page).await?;
        then.status(200)?.body_contains(&email)?;
        let html = then.body()?;
        let suffix = format!("/{action}");
        let path = html
            .split('"')
            .find(|path| path.starts_with(page) && path.ends_with(&suffix))
            .ok_or_else(|| anyhow::anyhow!("no {action} action on the review page"))?;
        anyhow::ensure!(!path.contains(&email));
        when.submitting_on_current_page(path, &[]).await?;
        then.redirects_to(&format!("{page}?done={done}"))?;
        when.visiting(page).await?;
        then.body_lacks(&email)?;
        let outbox = format!("SELECT count(*) FROM grund_outbox WHERE recipient = '{email}'");
        anyhow::ensure!(fixture.count(&outbox).await? == 0);
        anyhow::ensure!(fixture.count(accounts).await? == before);
        when.submitting_on_current_page(path, &[]).await?;
        then.redirects_to(&format!("{page}?error=gone"))?;
        if action == "accept" {
            let password = "a long enough password here";
            guest.signing_up(&username, &email, password).await?;
            answer.redirects_to("/signup/sent")?;
            guest
                .following_the_mailed_link(&email, "Confirm your email", "/verify?token=")
                .await?;
            guest
                .submitting_on_current_page("/verify", &[("token", &visitor.last_token()?)])
                .await?;
            guest.signing_in(&username, password).await?;
            answer.redirects_to("/")?;
            guest.visiting(page).await?;
            answer.status(404)?;
        }
    }
    let alerts =
        "SELECT count(*) FROM grund_notifications WHERE kind = 'operator.signup_requested'";
    anyhow::ensure!(fixture.count(alerts).await? > 0);
    let accepted = "SELECT count(*) FROM grund_signup_requests WHERE accepted_by IS NOT NULL";
    anyhow::ensure!(fixture.count(accepted).await? == 1);
    Ok(())
}
