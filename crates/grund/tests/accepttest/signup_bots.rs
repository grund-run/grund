use std::time::Duration;

use crate::accepttest::fixtures::{Given, When, testcase_configured};

fn page(given: &Given) -> String {
    given
        .testcase
        .data()
        .last
        .as_ref()
        .map(|r| r.text())
        .unwrap_or_default()
}

fn started_of(html: &str) -> String {
    let marker = "name=\"started\" value=\"";
    html.split_once(marker)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value.to_string())
        .unwrap_or_default()
}

async fn posting_signup(
    given: &Given,
    when: &When,
    username: &str,
    extra: &[(&str, &str)],
) -> anyhow::Result<()> {
    let email = format!("{username}@accept.test");
    let mut fields: Vec<(&str, &str)> = [
        ("username", username),
        ("email", email.as_str()),
        ("password", "a long enough password"),
    ]
    .into_iter()
    .filter(|(key, _)| extra.iter().all(|(name, _)| name != key))
    .collect();
    fields.extend_from_slice(extra);
    given.ensure_first_owner().await?;
    when.visiting("/signup").await?;
    when.submitting_on_current_page("/signup", &fields).await?;
    Ok(())
}

async fn accounts_named(given: &Given, username: &str) -> anyhow::Result<i64> {
    given
        .testcase
        .fixture
        .count(&format!(
            "SELECT count(*) FROM grund_accounts WHERE username = '{username}'"
        ))
        .await
}

#[tokio::test]
async fn a_filled_honeypot_is_answered_as_sent_and_creates_and_mails_nothing() -> anyhow::Result<()>
{
    let Some((given, when, then)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let name = given.a_fresh_name("bot");
    posting_signup(&given, &when, &name, &[("website", "http://spam.example")]).await?;
    then.redirects_to("/signup/sent")?;
    anyhow::ensure!(
        accounts_named(&given, &name).await? == 0,
        "the bot got an account"
    );
    let mails = "SELECT count(*) FROM grund_outbox WHERE kind = 'mail.verify_email'";
    anyhow::ensure!(
        given.testcase.fixture.count(mails).await? == 0,
        "a mail was queued"
    );
    Ok(())
}

#[tokio::test]
async fn a_form_posted_too_soon_is_shown_again_and_passes_once_time_has_passed()
-> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_MIN_FILL_SECONDS", "2")]).await?
    else {
        return Ok(());
    };
    let name = given.a_fresh_name("quick");
    given.ensure_first_owner().await?;
    when.visiting("/signup").await?;
    let started = started_of(&page(&given));
    anyhow::ensure!(!started.is_empty(), "the form carries no stamp");
    posting_signup(&given, &when, &name, &[("started", &started)]).await?;
    then.status(422)?
        .body_contains("quicker than anyone types")?;
    anyhow::ensure!(accounts_named(&given, &name).await? == 0);

    tokio::time::sleep(Duration::from_secs(2)).await;
    let fields = [
        ("username", name.as_str()),
        ("email", &format!("{name}@accept.test")),
        ("password", "a long enough password"),
        ("started", &started_of(&page(&given))),
    ];
    when.submitting_on_current_page("/signup", &fields).await?;
    then.redirects_to("/signup/sent")?;
    anyhow::ensure!(accounts_named(&given, &name).await? == 1);
    Ok(())
}

#[tokio::test]
async fn a_post_without_a_served_form_has_expired() -> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_MIN_FILL_SECONDS", "2")]).await?
    else {
        return Ok(());
    };
    let name = given.a_fresh_name("direct");
    posting_signup(&given, &when, &name, &[]).await?;
    then.status(422)?.body_contains("This form expired")?;
    anyhow::ensure!(accounts_named(&given, &name).await? == 0);
    Ok(())
}

#[tokio::test]
async fn a_disposable_or_operator_blocked_domain_is_refused() -> anyhow::Result<()> {
    let file = std::env::temp_dir().join(format!("blocked-{}.txt", std::process::id()));
    std::fs::write(&file, "# ours\nblocked.test\n")?;
    let path = file.display().to_string();
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_BLOCKED_EMAIL_DOMAINS_FILE", &path)]).await?
    else {
        return Ok(());
    };
    for email in ["someone@mailinator.com", "someone@mx.blocked.test"] {
        let name = given.a_fresh_name("blocked");
        posting_signup(&given, &when, &name, &[("email", email)]).await?;
        then.status(422)?
            .body_contains("Use a permanent email address.")?;
        anyhow::ensure!(
            accounts_named(&given, &name).await? == 0,
            "{email} got through"
        );
    }
    Ok(())
}
