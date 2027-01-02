use serde_json::{Value, json};

use super::*;
use crate::{
    api::Api,
    commands::{changes, done, dry_run},
    context::Ctx,
    error::{CliError, CliResult, Code},
    output::Output,
};

pub(super) async fn restore(api: &Api, org: &str, app: String, preview: bool) -> CliResult<Output> {
    let request = json!({"organisation": org, "name": app});
    if preview {
        return Ok(dry_run(
            &[(format!("{SERVICE}/RestoreApp"), request)],
            vec![],
        ));
    }
    api.call(&format!("{SERVICE}/RestoreApp"), request).await?;
    Ok(done(format!("Restored {app}.")))
}

pub(super) async fn updates(
    api: &Api,
    org: &str,
    app: String,
    check: bool,
    preview: bool,
) -> CliResult<Output> {
    get_app(api, org, &app).await?;
    let request = json!({"organisation": org, "name": app});
    if preview {
        return Ok(dry_run(
            &[(format!("{SERVICE}/CheckAppUpdate"), request)],
            vec![],
        ));
    }
    let method = if check {
        "CheckAppUpdate"
    } else {
        "GetAppUpdate"
    };
    let answer = api.call(&format!("{SERVICE}/{method}"), request).await?;
    Ok(Output::fields(answer))
}

pub(super) async fn create(
    api: &Api,
    org: &str,
    app: String,
    copies: Option<u32>,
    preview: bool,
) -> CliResult<Output> {
    let mut request = json!({"organisation": org, "name": app});
    if let Some(copies) = copies {
        request["settings"] = json!({"copies": copies});
    }
    if preview {
        return Ok(dry_run(
            &[(format!("{SERVICE}/CreateApp"), request)],
            vec![],
        ));
    }
    let answer = api.call(&format!("{SERVICE}/CreateApp"), request).await?;
    Ok(Output::fields(answer))
}

pub(super) async fn rollback(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    (app, release): (String, u32),
    follow: Follow,
    preview: bool,
) -> CliResult<Output> {
    let request = json!({"organisation": org, "name": app, "release": release});
    if preview {
        let releases = releases(api, org, &app).await?;
        let target = releases
            .iter()
            .find(|r| r["number"].as_u64() == Some(u64::from(release)))
            .ok_or_else(|| {
                CliError::new(Code::NotFound, format!("{app} has no release {release}"))
                    .hint(format!("grund app history {app}"))
            })?;
        let newest = releases.first().cloned().unwrap_or(Value::Null);
        return Ok(dry_run(
            &[(format!("{SERVICE}/Rollback"), request)],
            changes("/spec", &newest["spec"], &target["spec"]),
        ));
    }
    let answer = api.call(&format!("{SERVICE}/Rollback"), request).await?;
    let mut result = json!({"app": app, "release": answer["release"].clone()});
    if follow.wait {
        result["rollout"] = wait(ctx, api, org, &app, &answer["release"], follow.timeout).await?;
    }
    Ok(Output::fields(result))
}
