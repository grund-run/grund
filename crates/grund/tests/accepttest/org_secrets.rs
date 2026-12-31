use serde_json::json;

use crate::accepttest::{
    fixtures::{random_hex, secrets, set_secret as set, testcase_configured},
    stacks::token,
};

#[tokio::test]
async fn owners_set_list_and_delete_and_no_answer_or_log_carries_a_value() -> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let owner = given.a_signed_in_account().await?;
    let org = owner.username.as_str();
    let value = format!("kek-{}", random_hex(12));
    secrets(&when, &then, "SetSecret", set(org, "keystone-kek", "first")).await?;
    then.status(200)?;
    let second = secrets(&when, &then, "SetSecret", set(org, "keystone-kek", &value)).await?;
    then.status(200)?;
    anyhow::ensure!(second["secret"]["version"] == 2, "{second}");
    let listed = secrets(&when, &then, "ListSecrets", json!({"organisation": org})).await?;
    then.status(200)?;
    let newest = &listed["secrets"][0];
    anyhow::ensure!(
        newest["name"] == "keystone-kek" && newest["version"] == 2 && newest["updatedBy"] == org,
        "{listed}"
    );
    for answer in [&second, &listed] {
        let text = answer.to_string();
        anyhow::ensure!(
            !text.contains(&value) && !text.contains("first"),
            "{answer}"
        );
    }
    let (stranger, stranger_when, stranger_then) = given.testcase.another_browser();
    stranger.a_signed_in_account().await?;
    let list = json!({"organisation": org});
    secrets(&stranger_when, &stranger_then, "ListSecrets", list).await?;
    stranger_then.status(404)?.connect_code("not_found")?;
    let delete = json!({"organisation": org, "name": "keystone-kek"});
    for status in [200, 404] {
        secrets(&when, &then, "DeleteSecret", delete.clone()).await?;
        then.status(status)?;
    }
    anyhow::ensure!(
        !given.testcase.fixture.log().contains(&value),
        "a log carries a secret value"
    );
    Ok(())
}

#[tokio::test]
async fn a_member_lists_but_is_refused_every_change_and_only_a_full_token_sets()
-> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let owner = given.a_signed_in_account().await?;
    let org = owner.username.as_str();
    secrets(&when, &then, "SetSecret", set(org, "keystone-kek", "owner")).await?;
    then.status(200)?;
    let (member_when, member_then) = given.a_member_of(&when, org).await?;
    let listed = secrets(
        &member_when,
        &member_then,
        "ListSecrets",
        json!({"organisation": org}),
    )
    .await?;
    member_then.status(200)?;
    anyhow::ensure!(listed["secrets"][0]["name"] == "keystone-kek", "{listed}");
    for (method, body) in [
        ("SetSecret", set(org, "keystone-kek", "member")),
        (
            "RenameSecret",
            json!({"organisation": org, "name": "keystone-kek", "newName": "mine"}),
        ),
        (
            "PruneSecret",
            json!({"organisation": org, "name": "keystone-kek"}),
        ),
        (
            "DeleteSecret",
            json!({"organisation": org, "name": "keystone-kek"}),
        ),
    ] {
        secrets(&member_when, &member_then, method, body).await?;
        member_then.status(403)?.connect_code("permission_denied")?;
    }
    let deploy = token(&when, &then, org, "deploy-bot", "TOKEN_SCOPE_DEPLOY", &[]).await?;
    let release = token(&when, &then, org, "forest", "TOKEN_SCOPE_RELEASE", &[]).await?;
    let full = token(&when, &then, org, "admin-bot", "TOKEN_SCOPE_FULL", &[]).await?;
    for (bearer, status) in [(&deploy, 403), (&release, 403), (&full, 200)] {
        let body = set(org, "from-token", "t").to_string();
        let path = "/grund.secret.v1.SecretService/SetSecret";
        when.calling_with(path, &body, &[("Authorization", bearer)])
            .await?;
        then.status(status)?;
    }
    Ok(())
}
