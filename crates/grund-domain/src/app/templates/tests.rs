use super::*;
use grund_config::app::spec::{AppName, ImageReference};

#[test]
fn clickhouse_admin_is_opt_in_and_omission_preserves_the_default_spec_bytes() {
    let default = find("clickhouse").unwrap();
    let baseline = serde_json::to_vec(&default.spec(false).unwrap()).unwrap();
    for settings in [
        None,
        Some(&grund_config::stack::TemplateSettings::default()),
    ] {
        let resolved = resolve("clickhouse", settings).unwrap();
        assert_eq!(resolved.secret_variables, default.secret_variables);
        assert_eq!(
            serde_json::to_vec(&resolved.spec(false).unwrap()).unwrap(),
            baseline
        );
    }
    let settings = grund_config::stack::TemplateSettings {
        admin: true,
        ..Default::default()
    };
    let admin = resolve("clickhouse", Some(&settings)).unwrap();
    let mut spec = admin.spec(false).unwrap();
    spec.clone().validate().unwrap();
    assert_eq!(admin.secret_variables.len(), 4);
    assert_ne!(spec.command, default.spec(false).unwrap().command);
    spec.env = default.spec(false).unwrap().env;
    spec.command = default.spec(false).unwrap().command;
    assert_eq!(serde_json::to_vec(&spec).unwrap(), baseline);
}

#[test]
fn every_available_template_is_a_valid_spec_pinned_by_digest() {
    for template in CATALOGUE.iter().filter(|t| t.unavailable.is_none()) {
        AppName::parse(template.key).expect("its key is an app name");
        let reference = ImageReference::parse(template.image).expect("a reference");
        assert!(reference.digest.is_some(), "{} is pinned", template.key);
        assert!(reference.tag.is_some(), "{} keeps its tag", template.key);
        for public in [false, true] {
            let spec = template.spec(public).expect("available");
            let spec = spec
                .validate()
                .unwrap_or_else(|e| panic!("{}: {e}", template.key));
            let text = grund_config::app::file::render(
                template.key,
                &spec,
                &grund_config::app::spec::AppSettings::default(),
                "x",
            );
            assert_eq!(
                grund_config::app::file::parse_app(&text, template.key)
                    .unwrap()
                    .spec,
                spec
            );
        }
    }
}

#[test]
fn only_a_publishable_port_is_ever_public() {
    for template in CATALOGUE {
        let Some(spec) = template.spec(true) else {
            continue;
        };
        for port in spec.ports {
            assert_eq!(
                port.public,
                template.publishable == Some(port.name.as_str())
            );
        }
        assert!(
            template
                .spec(false)
                .unwrap()
                .ports
                .iter()
                .all(|port| !port.public)
        );
    }
}

#[test]
fn stateful_templates_keep_one_app_owned_data_volume_and_credentials_out_of_plain_env() {
    for key in ["postgres", "postgres-18", "redis", "seaweedfs"] {
        let template = find(key).unwrap();
        let storage = template.storage.unwrap();
        let spec = template.spec(false).unwrap().validate().unwrap();
        let [volume] = spec.volumes.as_slice() else {
            panic!("{key} must have one data volume");
        };
        assert_eq!(volume.name, "data");
        assert_eq!(volume.path, storage.path);
        assert_eq!(volume.source, None);
        assert_eq!(volume.size_gib, None);
        assert!(!volume.backup);
        for variable in template.secret_variables {
            assert!(spec.env.iter().all(|env| env.name != *variable));
        }
        let check = spec.check.unwrap();
        assert_eq!(check.kind, CheckKind::Tcp);
        assert_eq!(check.port, spec.ports[0].port);
    }
}
