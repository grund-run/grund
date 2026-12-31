use crate::accepttest::fixtures::{Given, testcase_configured};

async fn accounts_named(given: &Given, username: &str) -> anyhow::Result<i64> {
    let query = format!("SELECT count(*) FROM grund_accounts WHERE username = '{username}'");
    given.testcase.fixture.count(&query).await
}

#[tokio::test]
async fn prune_accounts_lists_first_then_removes_bots_and_named_accounts_only() -> anyhow::Result<()>
{
    let Some((given, _, _)) = testcase_configured(&[("GRUND_UNVERIFIED_ACCOUNT_TTL", "0")]).await?
    else {
        return Ok(());
    };
    let owner = given.the_owner().await?;
    let bot = given
        .testcase
        .another_browser()
        .0
        .an_unconfirmed_account()
        .await?;
    let fresh = given
        .testcase
        .another_browser()
        .0
        .an_unconfirmed_account()
        .await?;
    let tester = given.testcase.another_browser().0.an_account().await?;
    let check = given
        .testcase
        .another_browser()
        .0
        .an_unconfirmed_account()
        .await?;
    let fixture = &given.testcase.fixture;
    let backdate = format!(
        "UPDATE grund_accounts SET registered_at = now() - interval '100 hours' WHERE username IN ('{}', '{}')",
        bot.username, check.username
    );
    fixture.sql(&backdate).await?;
    let verified = fixture
        .running(&["account-admin", "verify", &check.username])
        .await?;
    anyhow::ensure!(verified.success, "verify failed: {}", verified.stderr);
    let confirmed = format!(
        "SELECT count(*) FROM grund_accounts WHERE username = '{}' AND email_verified_at IS NOT NULL",
        check.username
    );
    anyhow::ensure!(
        fixture.count(&confirmed).await? == 1,
        "verify left it unconfirmed"
    );
    let named = format!("{},{}", tester.username, owner.username);
    let args = [
        "account-admin",
        "prune",
        "--unconfirmed-older-than",
        "72",
        "--account",
        &named,
    ];

    let listed = fixture.running(&args).await?;
    anyhow::ensure!(listed.success, "the dry run failed: {}", listed.stderr);
    anyhow::ensure!(
        listed.line("remove", &bot.username).is_some(),
        "{}",
        listed.stdout
    );
    anyhow::ensure!(
        listed.line("remove", &tester.username).is_some(),
        "{}",
        listed.stdout
    );
    anyhow::ensure!(
        listed.line("keep", &owner.username).is_some(),
        "{}",
        listed.stdout
    );
    anyhow::ensure!(
        !listed.stdout.contains(&fresh.username) && !listed.stdout.contains(&check.username),
        "{}",
        listed.stdout
    );
    anyhow::ensure!(
        accounts_named(&given, &bot.username).await? == 1,
        "a dry run removed"
    );

    let applied = fixture.running(&[&args[..], &["--apply"]].concat()).await?;
    anyhow::ensure!(applied.success, "--apply failed: {}", applied.stderr);
    anyhow::ensure!(
        applied.stdout.contains("2 removed, 1 kept."),
        "{}",
        applied.stdout
    );
    for (account, left) in [
        (&bot, 0),
        (&tester, 0),
        (&fresh, 1),
        (&owner, 1),
        (&check, 1),
    ] {
        let found = accounts_named(&given, &account.username).await?;
        anyhow::ensure!(
            found == left,
            "{} has {found} rows, not {left}",
            account.username
        );
    }
    let slugs = format!(
        "SELECT count(*) FROM grund_organisations WHERE slug IN ('{}', '{}') AND deleted_at IS NULL",
        fresh.username, owner.username
    );
    anyhow::ensure!(
        fixture.count(&slugs).await? == 2,
        "a kept organisation was touched"
    );

    let (again, _, again_then) = given.testcase.another_browser();
    again.an_unconfirmed_account_named(&bot.username).await?;
    again_then.redirects_to("/signup/sent")?;
    Ok(())
}
