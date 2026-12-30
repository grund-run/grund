use serde_json::json;

use crate::accepttest::{
    domains::{a_custom_name, domain_call, status_of, verified},
    stack_host_steps::{app_of, call, public, refused, release, settled, site},
    traffic::a_stack_with,
};

#[tokio::test]
async fn a_declared_host_binds_on_create_and_unbinds_when_removed_from_the_file()
-> anyhow::Result<()> {
    let Some(stack) = a_stack_with(&[]).await? else {
        return Ok(());
    };
    let (when, then) = (&stack.when, &stack.then);
    let org = stack.given.a_signed_in_account().await?.username;
    let _machine = stack.a_machine(&org, "box").await?;
    let parent = a_custom_name();
    verified(&stack, when, then, &org, &parent).await?;
    let host = format!("www.{parent}");
    let image = stack.publish_image("web", "1");
    let [preview, deployed] =
        release(when, then, &org, &site(&image, &public(Some(&[&host])))).await?;
    anyhow::ensure!(
        preview.1["preview"]["addedHosts"] == json!([host]),
        "{preview:?}"
    );
    let app = app_of(&deployed)?;
    let bound = status_of(when, then, &org, &host).await?;
    anyhow::ensure!(
        bound["app"] == app.as_str() && bound["verifiedAt"].is_string(),
        "{bound}"
    );
    settled(when, then, &org).await?;
    let [preview, deployed] = release(when, then, &org, &site(&image, &public(Some(&[])))).await?;
    anyhow::ensure!(
        preview.1["preview"]["removedHosts"] == json!([host]),
        "{preview:?}"
    );
    app_of(&deployed)?;
    let unbound = status_of(when, then, &org, &host).await?;
    anyhow::ensure!(
        unbound["app"].as_str().is_none_or(str::is_empty),
        "{unbound}"
    );
    Ok(())
}

#[tokio::test]
async fn an_unverified_host_refuses_the_deploy_before_anything_is_created() -> anyhow::Result<()> {
    let Some(stack) = a_stack_with(&[]).await? else {
        return Ok(());
    };
    let (when, then) = (&stack.when, &stack.then);
    let org = stack.given.a_signed_in_account().await?.username;
    let host = format!("www.{}", a_custom_name());
    let yaml = site(&stack.publish_image("web", "1"), &public(Some(&[&host])));
    let [preview, deployed] = release(when, then, &org, &yaml).await?;
    refused(&preview, "not under a domain this organisation verified")?;
    refused(&deployed, "not under a domain this organisation verified")?;
    let missing = call(
        when,
        then,
        "GetStack",
        json!({"organisation": org, "name": "site"}),
    )
    .await?;
    anyhow::ensure!(
        missing.0 == 404,
        "the refused deploy created a stack: {missing:?}"
    );
    let domain = status_of(when, then, &org, &host).await?;
    anyhow::ensure!(
        domain.is_null(),
        "the refused deploy added a domain: {domain}"
    );
    Ok(())
}

#[tokio::test]
async fn only_the_org_with_the_most_specific_verified_domain_binds_hosts_under_it()
-> anyhow::Result<()> {
    let Some(stack) = a_stack_with(&[]).await? else {
        return Ok(());
    };
    let (when, then) = (&stack.when, &stack.then);
    let prod = stack.given.a_signed_in_account().await?.username;
    let (dev_given, dev_when, dev_then) = stack.given.testcase.another_browser();
    let dev = dev_given.a_signed_in_account().await?.username;
    let parent = a_custom_name();
    let dev_domain = format!("dev.{parent}");
    verified(&stack, when, then, &prod, &parent).await?;
    verified(&stack, &dev_when, &dev_then, &dev, &dev_domain).await?;
    let yaml = site(
        &stack.publish_image("web", "1"),
        &public(Some(&[&format!("keystone.{dev_domain}")])),
    );
    let [preview, deployed] = release(when, then, &prod, &yaml).await?;
    let words = format!("under {dev_domain}, which another organisation verified");
    refused(&preview, &words)?;
    refused(&deployed, &words)?;
    let [_, deployed] = release(&dev_when, &dev_then, &dev, &yaml).await?;
    let app = app_of(&deployed)?;
    let bound = status_of(
        &dev_when,
        &dev_then,
        &dev,
        &format!("keystone.{dev_domain}"),
    )
    .await?;
    anyhow::ensure!(bound["app"] == app.as_str(), "{bound}");
    Ok(())
}

#[tokio::test]
async fn a_stack_without_hosts_keeps_its_hand_bound_domain_across_deploys() -> anyhow::Result<()> {
    let Some(stack) = a_stack_with(&[("GRUND_APP_DOMAINS", "custom-only")]).await? else {
        return Ok(());
    };
    let (when, then) = (&stack.when, &stack.then);
    let org = stack.given.a_signed_in_account().await?.username;
    let _machine = stack.a_machine(&org, "box").await?;
    let image = stack.publish_image("web", "1");
    let app = app_of(&release(when, then, &org, &site(&image, "")).await?[1])?;
    settled(when, then, &org).await?;
    let name = a_custom_name();
    verified(&stack, when, then, &org, &name).await?;
    let bind = json!({"organisation": org, "name": name, "app": app});
    let answer = domain_call(when, then, "BindDomain", bind).await?;
    anyhow::ensure!(answer.0 == 200, "BindDomain: {answer:?}");
    for yaml in [
        site(&image, &public(None)),
        site(&stack.publish_image("web", "2"), &public(None)),
    ] {
        let [preview, deployed] = release(when, then, &org, &yaml).await?;
        let plan = &preview.1["preview"];
        anyhow::ensure!(
            plan["addedHosts"].is_null() && plan["removedHosts"].is_null(),
            "{plan}"
        );
        app_of(&deployed)?;
        settled(when, then, &org).await?;
        let still = status_of(when, then, &org, &name).await?;
        anyhow::ensure!(
            still["app"] == app.as_str(),
            "a deploy without hosts touched {still}"
        );
    }
    Ok(())
}
