use std::sync::Arc;

use connectrpc::ErrorCode;
use grund_proto::grund::stack::v1::{DeployStackRequest, LaunchSecret};
use uuid::Uuid;

use super::*;

fn token(scope: TokenScope) -> TokenCaller {
    TokenCaller {
        account_id: Uuid::now_v7(),
        token_id: Uuid::now_v7(),
        organisation_id: Uuid::now_v7(),
        scope,
        apps: None,
    }
}

#[test]
fn a_release_token_reaches_stack_releases_and_reads_only() {
    let release = token(TokenScope::Release);
    for path in PROCEDURES {
        admits(path, Some(&release)).unwrap();
    }
    for path in [
        "/grund.stack.v1.StackService/DeleteStack",
        "/grund.stack.v1.StackService/RestartStack",
        "/grund.app.v1.AppService/SetSecret",
        "/grund.app.v1.AppService/Deploy",
        "/grund.volume.v1.VolumeService/CreateVolume",
        "/grund.domain.v1.DomainService/ListDomains",
        "/grund.organisation.v1.OrganisationService/ListMembers",
        "/grund.token.v1.TokenService/CreateToken",
    ] {
        assert_eq!(
            admits(path, Some(&release)).unwrap_err().code,
            ErrorCode::PermissionDenied,
            "{path}"
        );
    }
}

#[test]
fn other_callers_are_left_to_the_authorization_table() {
    let path = "/grund.app.v1.AppService/SetSecret";
    admits(path, None).unwrap();
    admits(path, Some(&token(TokenScope::Deploy))).unwrap();
    admits(path, Some(&token(TokenScope::Full))).unwrap();
    let restricted = TokenCaller {
        apps: Some(Arc::from(vec!["web".to_string()])),
        ..token(TokenScope::Deploy)
    };
    admits(path, Some(&restricted)).unwrap();
}

#[test]
fn a_release_deploy_names_secrets_but_never_sends_their_values() {
    let mut input = DeployStackRequest {
        confirmed_removals: vec!["worker".into()],
        refresh_template: "db".into(),
        ..Default::default()
    };
    deploy(&input).unwrap();
    input.secrets.push(LaunchSecret {
        service: "web".into(),
        name: "api-key".into(),
        value: "hunter2".into(),
        ..Default::default()
    });
    assert_eq!(
        deploy(&input).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
