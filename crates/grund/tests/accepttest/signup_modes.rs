use crate::accepttest::fixtures::testcase_configured;

#[tokio::test]
async fn open_sign_up_mails_the_link_at_once() -> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_configured(&[("GRUND_SIGNUP_MODE", "open")]).await?
    else {
        return Ok(());
    };
    given.the_owner().await?;
    let (stranger, _, _) = given.testcase.another_browser();
    let account = stranger.an_account().await?;
    let (_, signing_in, signed_in) = given.testcase.another_browser();
    signing_in
        .signing_in(&account.username, &account.password)
        .await?;
    signed_in.status(303)?;
    when.visiting("/signup/sent").await?;
    then.body_contains("Check your inbox")?;
    let waiting = "SELECT count(*) FROM grund_accounts WHERE approval_requested_at IS NOT NULL";
    anyhow::ensure!(
        given.testcase.fixture.count(waiting).await? == 0,
        "an open sign-up waits"
    );
    Ok(())
}

#[tokio::test]
async fn closed_sign_up_refuses_the_form_and_hides_the_link() -> anyhow::Result<()> {
    for setting in [
        ("GRUND_SIGNUP_MODE", "closed"),
        ("GRUND_SIGNUP_ENABLED", "false"),
    ] {
        let Some((given, when, then)) = testcase_configured(&[setting]).await? else {
            return Ok(());
        };
        given.the_owner().await?;
        let (_, visitor, visitor_then) = given.testcase.another_browser();
        visitor.visiting("/signup").await?;
        visitor_then.status(403)?.body_contains("invite-only")?;
        visitor.visiting("/login").await?;
        visitor_then.status(200)?.body_lacks("Create an account")?;
        let fields = [
            ("username", "closed-bot"),
            ("email", "closed-bot@accept.test"),
            ("password", "a long enough password"),
        ];
        visitor
            .submitting_on_current_page("/signup", &fields)
            .await?;
        visitor_then.status(403)?;
        let accounts = "SELECT count(*) FROM grund_accounts WHERE username = 'closed-bot'";
        anyhow::ensure!(
            given.testcase.fixture.count(accounts).await? == 0,
            "{setting:?}"
        );
        let _ = (when, then);
    }
    Ok(())
}

#[tokio::test]
async fn a_contradicting_old_switch_stops_the_start() -> anyhow::Result<()> {
    let settings = [
        ("GRUND_SIGNUP_MODE", "approval"),
        ("GRUND_SIGNUP_ENABLED", "false"),
    ];
    let Some((given, _, _)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let ran = given
        .testcase
        .fixture
        .running_with(&["serve"], &settings)
        .await?;
    anyhow::ensure!(!ran.success, "serve started with contradicting settings");
    anyhow::ensure!(
        ran.stderr.contains("remove GRUND_SIGNUP_ENABLED"),
        "{}",
        ran.stderr
    );
    Ok(())
}
