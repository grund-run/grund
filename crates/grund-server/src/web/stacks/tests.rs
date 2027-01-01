use super::*;

#[test]
fn an_existing_stack_never_accepts_a_missing_or_nonpositive_version() {
    for value in ["", "0", "-1", "9223372036854775808"] {
        assert!(expected(value).is_err());
    }
    assert_eq!(expected("7"), Ok(Some(7)));
}

#[test]
fn launch_secrets_remain_separate_from_the_file_and_are_consumed_once() {
    let mut form = DeployForm::from_pairs(vec![
        ("file".into(), "name: shop".into()),
        ("secrets_key".into(), "web.PASSWORD".into()),
        ("secrets_value".into(), "not-in-the-file".into()),
    ]);
    let secrets = form.take_secrets().unwrap();
    assert_eq!(secrets[0].service, "web");
    assert_eq!(secrets[0].value, "not-in-the-file");
    assert!(!form.file.contains(&secrets[0].value));
    assert!(form.secrets[0].1.is_empty());
    assert!(form.take_secrets().is_err());
}

#[test]
fn duplicate_or_unscoped_secret_bindings_are_refused() {
    for bindings in [
        vec!["PASSWORD"],
        vec!["web.PASSWORD", "web.PASSWORD"],
        vec![".PASSWORD"],
    ] {
        let mut form = DeployForm {
            secrets: bindings
                .into_iter()
                .map(|key| (key.into(), "secret".into()))
                .collect(),
            ..Default::default()
        };
        assert!(form.take_secrets().is_err());
    }
}

#[test]
fn a_refused_form_keeps_the_file_but_never_renders_launch_secret_values() {
    let form = DeployForm {
        file: "name: shop\nservices: {}".into(),
        secrets: vec![("web.PASSWORD".into(), "never-echo-this-value".into())],
        ..Default::default()
    };
    let errors = field_error("file", "Check the service definition.");
    let html = crate::templates::compiled::pages::stack_deploy::render(&DeployPage {
        slug: "shop",
        manages: true,
        csrf: "csrf",
        form: &form,
        preview: None,
        errors: &errors,
        starters: starters::OPTIONS,
        secret_names: vec![("web.PASSWORD".into(), String::new())],
        managed: None,
    });
    assert!(html.contains("name: shop"));
    assert!(html.contains("aria-invalid=\"true\""));
    assert!(!html.contains("never-echo-this-value"));
}
