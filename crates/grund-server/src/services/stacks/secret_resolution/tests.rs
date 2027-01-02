use super::*;
use grund_config::app::spec::SecretEnv;

fn service(template: Option<&str>) -> Service {
    let declared =
        grund_config::app::file::parse_app("apps:\n  web:\n    image: nginx:1\n", "web").unwrap();
    let mut spec = declared.spec;
    for (env, secret) in [
        ("API", "api-token"),
        ("DB", "stack-ref-0a1b"),
        ("KEY", "launch-key"),
    ] {
        spec.secrets.push(SecretEnv {
            env: env.into(),
            secret: secret.into(),
        });
    }
    Service {
        app_id: Uuid::nil(),
        app_name: "shop-web".into(),
        release: Release {
            number: 1,
            spec,
            image_digest: String::new(),
            platforms: vec![],
            exposed_ports: None,
            secret_versions: vec![],
            source: ReleaseSource::File,
            rollback_of: None,
            note: String::new(),
            created_by: Uuid::nil(),
            created_at: Utc::now(),
            external_release: None,
            request: None,
        },
        settings: grund_config::app::spec::AppSettings::validate(declared.settings).unwrap(),
        depends_on: vec![],
        exclusive: false,
        template: template.map(str::to_owned),
    }
}

fn resolver(selected: Option<&str>) -> Resolver<'_> {
    Resolver {
        org: Uuid::nil(),
        actor: Uuid::nil(),
        service: "web",
        selected,
    }
}

#[test]
fn only_bindings_nothing_else_answers_resolve_from_the_organisation() {
    let launch = [InputSecret {
        service: "web".into(),
        name: "launch-key".into(),
        value: "v".into(),
    }];
    let web = service(None);
    assert_eq!(resolver(None).bindings(&web, &launch), ["api-token"]);
    assert_eq!(
        resolver(Some("web")).bindings(&web, &[]),
        ["api-token", "launch-key"]
    );
    assert!(resolver(Some("worker")).bindings(&web, &[]).is_empty());
    assert!(
        resolver(None)
            .bindings(&service(Some("redis")), &[])
            .is_empty()
    );
}
