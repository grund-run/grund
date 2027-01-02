use anyhow::Context;
use serde_json::{Value, json};

use crate::accepttest::{
    fixtures::{When, testcase_with_mail},
    stacks::token,
};

pub(super) const SCRATCH: &str = "/grund.volume.v1.ScratchCopyService";

fn procedures(org: &str) -> [(&'static str, Value); 4] {
    [
        (
            "RestoreScratchCopy",
            json!({"organisation": org, "volume": "shop-db-data", "stack": "rehearsal",
                "ttlSeconds": 3600, "idempotencyKey": "refused"}),
        ),
        ("ListScratchCopies", json!({"organisation": org})),
        (
            "RenewScratchCopy",
            json!({"organisation": org, "volume": "shop-db-copy", "ttlSeconds": 3600}),
        ),
        (
            "DiscardScratchCopy",
            json!({"organisation": org, "volume": "shop-db-copy"}),
        ),
    ]
}

async fn calling(
    when: &When,
    bearer: Option<&str>,
    (method, body): &(&str, Value),
) -> anyhow::Result<()> {
    let path = format!("{SCRATCH}/{method}");
    let headers: &[(&str, &str)] = match bearer {
        Some(bearer) => &[("Authorization", bearer)],
        None => &[],
    };
    when.calling_with(&path, &body.to_string(), headers).await?;
    Ok(())
}

#[tokio::test]
async fn only_owners_and_admins_reach_scratch_copies() -> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_with_mail().await? else {
        return Ok(());
    };
    let org = given.a_signed_in_account().await?.username;
    let (guest, guest_when, guest_then) = given.testcase.another_browser();
    let member = guest.a_signed_in_account().await?;
    when.inviting(&org, &member.email, "member").await?;
    then.status(303)?;
    let subject = format!("Join {org} on grund");
    let link = guest_when
        .the_mailed_link(&member.email, &subject, "/invite?token=")
        .await?;
    guest_when.visiting(&link).await?;
    let invite = guest.last_token()?;
    guest_when
        .submitting_on_current_page("/invite", &[("token", &invite)])
        .await?;
    guest_then.redirects_to(&format!("/{org}"))?;
    let deploy = token(&when, &then, &org, "ci", "TOKEN_SCOPE_DEPLOY", &[]).await?;
    let release = token(&when, &then, &org, "forest", "TOKEN_SCOPE_RELEASE", &[]).await?;
    let full = token(&when, &then, &org, "ops", "TOKEN_SCOPE_FULL", &[]).await?;
    let (_, client, result) = given.testcase.another_browser();
    for call in procedures(&org) {
        for (who, at, bearer) in [
            ("member", (&guest_when, &guest_then), None),
            ("deploy token", (&client, &result), Some(deploy.as_str())),
            ("release token", (&client, &result), Some(release.as_str())),
        ] {
            calling(at.0, bearer, &call).await?;
            at.1.status(403)
                .and_then(|then| then.connect_code("permission_denied"))
                .with_context(|| format!("a {who} reached {}", call.0))?;
        }
        for (who, at, bearer) in [
            ("owner", (&when, &then), None),
            ("full token", (&client, &result), Some(full.as_str())),
        ] {
            calling(at.0, bearer, &call).await?;
            at.1.status_in(&[200, 404])
                .with_context(|| format!("the {who} was refused {}", call.0))?;
        }
    }
    Ok(())
}
