use serde_json::{Value, json};
use uuid::Uuid;

use super::*;
use crate::{
    api::Api,
    commands::{changes, dry_run},
    context::Ctx,
    error::{CliError, CliResult, Code},
    output::Output,
};

pub(super) async fn get_app(api: &Api, org: &str, app: &str) -> CliResult<Value> {
    api.call(
        &format!("{SERVICE}/GetApp"),
        json!({"organisation": org, "name": app}),
    )
    .await
}

pub(super) fn update_candidate<'a>(
    update: &'a Value,
    app: &str,
    reference: Option<&str>,
    digest: Option<&str>,
) -> CliResult<&'a Value> {
    if update["state"].as_str() != Some("APP_UPDATE_STATE_AVAILABLE") {
        let message = match update["state"].as_str() {
            Some("APP_UPDATE_STATE_CURRENT") => format!("{app} has no checked image changes"),
            Some("APP_UPDATE_STATE_PINNED") => format!("{app} has no watched image tag"),
            Some("APP_UPDATE_STATE_ERROR") => {
                format!("the last image update check for {app} failed")
            }
            _ => format!("{app} has no available checked image update"),
        };
        return Err(
            CliError::new(Code::Conflict, message).hint(format!("grund app updates {app} --check"))
        );
    }
    let mut candidates = update["candidates"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|candidate| {
            reference.is_none_or(|reference| candidate["reference"].as_str() == Some(reference))
                && digest.is_none_or(|digest| candidate["digest"].as_str() == Some(digest))
        });
    let candidate = candidates.next().ok_or_else(|| {
        CliError::usage("no checked update matches that selection")
            .hint(format!("grund app updates {app} --check"))
            .field(if reference.is_some() {
                "candidate"
            } else {
                "digest"
            })
    })?;
    if candidates.next().is_some() {
        return Err(CliError::usage("more than one checked image update matches; choose one explicitly")
            .hint(format!(
                "grund app updates {app} shows the choices; use --candidate REF and, if needed, --digest SHA256"
            ))
            .field("candidate"));
    }
    Ok(candidate)
}

pub(super) async fn update(ctx: &Ctx, api: &Api, org: &str, args: UpdateArgs) -> CliResult<Output> {
    get_app(api, org, &args.app).await?;
    let answer = api
        .call(
            &format!("{SERVICE}/GetAppUpdate"),
            json!({"organisation": org, "name": args.app}),
        )
        .await?;
    let update = &answer["update"];
    let candidate = update_candidate(
        update,
        &args.app,
        args.candidate.as_deref(),
        args.digest.as_deref(),
    )?;
    let base_release = update["baseRelease"]
        .as_u64()
        .filter(|number| *number > 0 && *number <= u64::from(u32::MAX));
    let base_digest = update["currentDigest"].as_str().filter(|s| !s.is_empty());
    let target_reference = candidate["reference"].as_str().filter(|s| !s.is_empty());
    let target_digest = candidate["digest"].as_str().filter(|s| !s.is_empty());
    let (Some(base_release), Some(base_digest), Some(target_reference), Some(target_digest)) =
        (base_release, base_digest, target_reference, target_digest)
    else {
        return Err(CliError::new(
            Code::Failed,
            "the instance returned an incomplete checked image update",
        )
        .hint(format!("grund app updates {} --check", args.app)));
    };
    let request = json!({
        "organisation": org,
        "name": args.app,
        "baseRelease": base_release,
        "baseDigest": base_digest,
        "targetReference": target_reference,
        "targetDigest": target_digest,
        "idempotencyKey": Uuid::now_v7().to_string(),
    });
    if args.dry_run {
        let mut changed = changes(
            "/spec/image",
            &update["currentImage"],
            &candidate["reference"],
        );
        changed.extend(changes(
            "/digest",
            &update["currentDigest"],
            &candidate["digest"],
        ));
        return Ok(dry_run(
            &[(format!("{SERVICE}/ApplyAppUpdate"), request)],
            changed,
        ));
    }
    let answer = api
        .call(&format!("{SERVICE}/ApplyAppUpdate"), request)
        .await?;
    let mut result = json!({"app": args.app, "release": answer["release"].clone()});
    if args.follow.wait {
        result["rollout"] = wait(
            ctx,
            api,
            org,
            &args.app,
            &answer["release"],
            args.follow.timeout,
        )
        .await?;
    }
    Ok(Output::fields(result))
}
