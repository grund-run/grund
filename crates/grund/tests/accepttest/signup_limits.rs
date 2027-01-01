use std::time::{Duration, Instant};

use crate::accepttest::fixtures::{Given, testcase_configured};

async fn count(given: &Given, query: &str) -> anyhow::Result<i64> {
    given.testcase.fixture.count(query).await
}

#[tokio::test]
async fn past_the_daily_caps_sign_up_pauses_mail_stops_and_the_operator_hears() -> anyhow::Result<()>
{
    let Some((given, _, _)) = testcase_configured(&[
        ("GRUND_SIGNUPS_PER_DAY", "2"),
        ("GRUND_SIGNUP_MAILS_PER_DAY", "1"),
    ])
    .await?
    else {
        return Ok(());
    };
    given.the_owner().await?;
    for prefix in ["first", "second"] {
        let (stranger, _, stranger_then) = given.testcase.another_browser();
        stranger
            .an_unconfirmed_account_named(&stranger.a_fresh_name(prefix))
            .await?;
        stranger_then.redirects_to("/signup/sent")?;
    }
    let mails = "SELECT count(*) FROM grund_outbox WHERE kind = 'mail.verify_email'";
    anyhow::ensure!(
        count(&given, mails).await? == 1,
        "the mail cap let a second mail out"
    );

    let (_, late, late_then) = given.testcase.another_browser();
    let name = given.a_fresh_name("third");
    late.signing_up(
        &name,
        &format!("{name}@accept.test"),
        "a long enough password",
    )
    .await?;
    late_then
        .status(503)?
        .body_contains("Sign-up is paused for today")?;
    let created = format!("SELECT count(*) FROM grund_accounts WHERE username = '{name}'");
    anyhow::ensure!(
        count(&given, &created).await? == 0,
        "a capped sign-up was created"
    );

    let alerts = "SELECT count(DISTINCT source_id) FROM grund_notifications \
                  WHERE kind = 'operator.signup_cap_reached'";
    anyhow::ensure!(count(&given, alerts).await? == 2, "one alert per cap");
    Ok(())
}

#[tokio::test]
async fn opting_into_cleanup_removes_old_unconfirmed_accounts_and_frees_the_username()
-> anyhow::Result<()> {
    let Some((given, _, _)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let backlog = given.an_unconfirmed_account().await?;
    let account = given.an_unconfirmed_account().await?;
    let confirmed = given.an_account().await?;
    let fixture = &given.testcase.fixture;
    fixture
        .sql(
            "INSERT INTO grund_unconfirmed_cleanup (active_since) VALUES (now() - interval '100 hours') \
             ON CONFLICT (singleton) DO UPDATE SET active_since = EXCLUDED.active_since",
        )
        .await?;
    fixture
        .sql("UPDATE grund_accounts SET registered_at = now() - interval '73 hours'")
        .await?;
    let before = format!(
        "UPDATE grund_accounts SET registered_at = now() - interval '200 hours' WHERE username = '{}'",
        backlog.username
    );
    fixture.sql(&before).await?;
    fixture
        .restart_with(&[("GRUND_UNVERIFIED_ACCOUNT_TTL", "72")])
        .await?;

    let named = |username: &str| {
        format!("SELECT count(*) FROM grund_accounts WHERE username = '{username}'")
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while count(&given, &named(&account.username)).await? != 0 {
        anyhow::ensure!(
            Instant::now() < deadline,
            "the unconfirmed account was not removed"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    anyhow::ensure!(count(&given, &named(&confirmed.username)).await? == 1);
    anyhow::ensure!(
        count(&given, &named(&backlog.username)).await? == 1,
        "a sign-up from before the cleanup was active went without the operator"
    );
    let emails = format!(
        "SELECT count(*) FROM grund_account_emails WHERE email = '{}'",
        account.email
    );
    anyhow::ensure!(count(&given, &emails).await? == 0, "its address was kept");

    let (again, _, again_then) = given.testcase.another_browser();
    again
        .an_unconfirmed_account_named(&account.username)
        .await?;
    again_then.redirects_to("/signup/sent")?;
    Ok(())
}
