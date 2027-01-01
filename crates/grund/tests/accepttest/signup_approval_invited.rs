use crate::accepttest::fixtures::testcase_configured;

#[tokio::test]
async fn an_invited_address_does_not_wait() -> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_MODE", "approval")]).await?
    else {
        return Ok(());
    };
    let owner = given.the_owner().await?;
    let name = given.a_fresh_name("invited");
    let address = format!("{name}@accept.test");
    let (_, guest_when, guest_then) = given.testcase.another_browser();
    guest_when
        .submitting("/signup", "/signup", &[("email", &address)])
        .await?;
    guest_then.status(200)?.body_contains("Request received")?;
    when.inviting(&owner.username, &address, "member").await?;
    then.redirects_to(&format!(
        "/{}/settings/members?done=invited",
        owner.username
    ))?;

    guest_when
        .submitting("/signup", "/signup", &[("email", &address)])
        .await?;
    guest_then.status(200)?.body_contains("name=\"password\"")?;
    guest_when
        .signing_up(&name, &address, "a long enough password here")
        .await?;
    guest_then.redirects_to("/signup/sent")?;
    guest_when
        .following_the_mailed_link(&address, "Confirm your email", "/verify?token=")
        .await?;
    guest_then.status(200)?;
    let requests = "SELECT count(*) FROM grund_signup_requests";
    anyhow::ensure!(given.testcase.fixture.count(requests).await? == 0);
    let waiting = "SELECT count(*) FROM grund_accounts WHERE approval_requested_at IS NOT NULL";
    anyhow::ensure!(
        given.testcase.fixture.count(waiting).await? == 0,
        "the invited sign-up waits"
    );
    Ok(())
}
