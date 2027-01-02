use grund_config::stack::TemplateSettings;

use super::super::{find, resolve};
use super::{PASSWORD_STEP, configure};
use crate::app::templates::logical::SERVE;

fn serve(spec: &grund_config::app::spec::AppSpec) -> Option<&str> {
    let env = spec.env.iter().find(|env| env.name == SERVE)?;
    Some(env.value.as_str())
}

#[test]
fn a_postgres_service_on_a_copy_sets_its_password_before_it_serves() {
    let logical = TemplateSettings {
        logical_replication: true,
        ..TemplateSettings::default()
    };
    for (key, settings) in [
        ("postgres", None),
        ("postgres-18", None),
        ("postgres-18", Some(&logical)),
    ] {
        let template = resolve(key, settings).unwrap();
        let mut spec = template.spec(false).unwrap();
        template.configure(&mut spec, settings);
        let before = serve(&spec).map(str::to_owned);
        configure(template, &mut spec);
        let stepped = serve(&spec).unwrap();
        assert!(stepped.starts_with(PASSWORD_STEP), "{key}");
        assert!(
            stepped.ends_with(
                before
                    .as_deref()
                    .unwrap_or(include_str!("../postgres-serve.sh"))
            ),
            "{key}"
        );
        assert!(
            spec.command[2].ends_with("eval \"$GRUND_POSTGRES_SERVE\"\n"),
            "{key}"
        );
        let once = spec.clone();
        configure(template, &mut spec);
        assert_eq!(spec, once, "{key}: configured once");
        spec.clone().validate().unwrap();
    }
}

#[test]
fn every_other_service_keeps_its_spec() {
    let redis = find("redis").unwrap();
    let mut spec = redis.spec(false).unwrap();
    let before = spec.clone();
    configure(redis, &mut spec);
    assert_eq!(spec, before);
    for key in ["postgres", "postgres-18"] {
        let spec = find(key).unwrap().spec(false).unwrap();
        assert!(!spec.command[2].contains("role's password"), "{key}");
        assert!(
            spec.env
                .iter()
                .all(|env| !env.value.contains("role's password")),
            "{key}"
        );
    }
}
