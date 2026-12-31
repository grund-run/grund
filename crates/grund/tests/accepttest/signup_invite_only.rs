use crate::accepttest::fixtures::{mail_count, testcase_configured};

#[tokio::test]
async fn an_invitation_creates_an_account_while_sign_up_is_off() -> anyhow::Result<()> {
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_SIGNUP_ENABLED", "false")]).await?
    else {
        return Ok(());
    };
    let owner = given.the_owner().await?;
    let address = format!("{}@accept.test", given.a_fresh_name("invited"));
    when.inviting(&owner.username, &address, "member").await?;
    then.redirects_to(&format!(
        "/{}/settings/members?done=invited",
        owner.username
    ))?;

    let (guest, guest_when, guest_then) = given.testcase.another_browser();
    guest_when.visiting("/signup").await?;
    guest_then.status(403)?.body_contains("invite-only")?;
    let link = guest_when
        .the_mailed_link(&address, "Join", "/invite?token=")
        .await?;
    guest_when.visiting(&link).await?;
    guest_then
        .status(200)?
        .body_contains("Create account and join")?;
    let username = guest.a_fresh_name("joined");
    let fields = [
        ("token", guest.last_token()?),
        ("username", username.clone()),
        ("password", "a long enough password here".to_string()),
    ];
    let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    guest_when
        .submitting_on_current_page("/invite", &fields)
        .await?;
    guest_then.redirects_to(&format!("/{}", owner.username))?;
    anyhow::ensure!(
        mail_count(&given, &address).await? == 1,
        "only the invitation was mailed"
    );
    Ok(())
}
