use crate::accepttest::fixtures::{Account, Given, mail_count, testcase_configured};

const APPROVAL: &[(&str, &str)] = &[("GRUND_SIGNUP_MODE", "approval")];

async fn outbox_rows_to(given: &Given, address: &str) -> anyhow::Result<i64> {
    let query = format!("SELECT count(*) FROM grund_outbox WHERE recipient = '{address}'");
    given.testcase.fixture.count(&query).await
}

#[tokio::test]
async fn a_sign_up_waits_for_an_admin_and_is_mailed_only_once_accepted() -> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_configured(APPROVAL).await? else {
        return Ok(());
    };
    given.the_owner().await?;
    let (stranger, stranger_when, stranger_then) = given.testcase.another_browser();
    let request: Account = stranger.an_unconfirmed_account().await?;
    stranger_then.redirects_to("/signup/sent")?;
    stranger_when.visiting("/signup/sent").await?;
    stranger_then.body_contains("waits for approval")?;
    anyhow::ensure!(
        outbox_rows_to(&given, &request.email).await? == 0,
        "mailed before acceptance"
    );
    let alerts =
        "SELECT count(*) FROM grund_notifications WHERE kind = 'operator.signup_requested'";
    anyhow::ensure!(
        given.testcase.fixture.count(alerts).await? == 1,
        "the admin was not told"
    );

    stranger_when
        .signing_in(&request.username, &request.password)
        .await?;
    stranger_then
        .status(200)?
        .body_contains("has not accepted your sign-up")?
        .sets_no_session_cookie()?;
    anyhow::ensure!(
        outbox_rows_to(&given, &request.email).await? == 0,
        "signing in mailed it"
    );

    when.visiting("/settings/signup-requests").await?;
    then.status(200)?
        .body_contains(&request.username)?
        .body_contains(&request.email)?;
    let accept = format!("/settings/signup-requests/{}/accept", request.username);
    when.submitting_on_current_page(&accept, &[]).await?;
    then.redirects_to("/settings/signup-requests?done=accepted")?;
    when.visiting("/settings/signup-requests").await?;
    then.body_lacks(&request.email)?;

    stranger_when
        .following_the_mailed_link(&request.email, "Confirm your email", "/verify?token=")
        .await?;
    stranger_when
        .submitting_on_current_page("/verify", &[("token", &stranger.last_token()?)])
        .await?;
    stranger_then.status(200)?;
    stranger_when
        .signing_in(&request.username, &request.password)
        .await?;
    stranger_then.status(303)?;
    anyhow::ensure!(
        mail_count(&given, &request.email).await? == 1,
        "one mail, the link"
    );
    stranger_when.visiting("/settings/signup-requests").await?;
    stranger_then.status(404)?;
    Ok(())
}

#[tokio::test]
async fn the_operator_lists_rejects_and_accepts_requests_from_the_command_line()
-> anyhow::Result<()> {
    let Some((given, _, _)) = testcase_configured(APPROVAL).await? else {
        return Ok(());
    };
    given.the_owner().await?;
    let (bot, _, _) = given.testcase.another_browser();
    let bot = bot.an_unconfirmed_account().await?;
    let (person, person_when, person_then) = given.testcase.another_browser();
    let person = person.an_unconfirmed_account().await?;
    let fixture = &given.testcase.fixture;

    let listed = fixture.running(&["account-admin", "requests"]).await?;
    anyhow::ensure!(listed.success, "requests failed: {}", listed.stderr);
    for username in [&bot.username, &person.username] {
        anyhow::ensure!(
            listed.stdout.contains(username.as_str()),
            "{}",
            listed.stdout
        );
    }

    let rejected = fixture
        .running(&["account-admin", "reject", &bot.username])
        .await?;
    anyhow::ensure!(rejected.success, "reject failed: {}", rejected.stderr);
    let named = format!(
        "SELECT count(*) FROM grund_accounts WHERE username = '{}'",
        bot.username
    );
    anyhow::ensure!(
        fixture.count(&named).await? == 0,
        "the username is still taken"
    );
    let again = fixture
        .running(&["account-admin", "reject", &bot.username])
        .await?;
    anyhow::ensure!(!again.success, "a second rejection succeeded");

    let accepted = fixture
        .running(&["account-admin", "accept", &person.username])
        .await?;
    anyhow::ensure!(accepted.success, "accept failed: {}", accepted.stderr);
    person_when
        .following_the_mailed_link(&person.email, "Confirm your email", "/verify?token=")
        .await?;
    person_then.status(200)?;

    anyhow::ensure!(
        outbox_rows_to(&given, &bot.email).await? == 0,
        "the rejected address was mailed"
    );
    let left = fixture.running(&["account-admin", "requests"]).await?;
    anyhow::ensure!(left.stdout.contains("0 waiting"), "{}", left.stdout);
    Ok(())
}
