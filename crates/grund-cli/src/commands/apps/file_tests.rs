use super::*;

const APP: &str = "apps:
  web:
    image: nginx
    ports: [{name: http, port: 80, protocol: http}]
  worker:
    image: busybox
";

fn written(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("grund.yaml");
    std::fs::write(&path, text).unwrap();
    (directory, path)
}

#[test]
fn an_app_file_is_submitted_unchanged_for_every_app_it_declares() {
    let (_directory, path) = written(APP);
    let text = read(&path).unwrap();
    assert_eq!(text, APP);
    assert_eq!(targets(&path, &text, None).unwrap(), ["web", "worker"]);
    assert_eq!(targets(&path, &text, Some("web")).unwrap(), ["web"]);
}

#[test]
fn a_newer_unknown_field_passes_through_to_the_instance() {
    let newer = APP.replace(
        "    image: busybox\n",
        "    image: busybox\n    a_later_field: {any: shape}\n",
    );
    assert!(grund_config::app::file::parse_app(&newer, "worker").is_err());
    let (_directory, path) = written(&newer);
    let text = read(&path).unwrap();
    assert_eq!(text, newer);
    assert_eq!(targets(&path, &text, None).unwrap(), ["web", "worker"]);
}

#[test]
fn an_invalid_value_gets_the_instances_field_named_refusal() {
    let invalid = APP.replace("port: 80", "port: eighty");
    let (_directory, path) = written(&invalid);
    let text = read(&path).unwrap();
    assert_eq!(targets(&path, &text, Some("web")).unwrap(), ["web"]);
    let refused = grund_config::app::file::parse_app(&text, "web").unwrap_err();
    let body = serde_json::json!({"code": "invalid_argument", "message": refused.to_string()});
    let rpc = "grund.app.v1.AppService/PreviewDeploy";
    let error = crate::api::refusal(rpc, 400, body.to_string().as_bytes());
    assert_eq!(error.code, Code::Invalid);
    assert!(
        error.message.starts_with("apps.web.ports[0].port: "),
        "{error:?}"
    );
}

#[test]
fn a_stack_file_points_at_grund_stack_deploy() {
    let (_directory, path) = written("stack:\n  name: shop\n  services: {}\n");
    let error = targets(&path, &read(&path).unwrap(), None).unwrap_err();
    assert!(error.to_string().contains("grund stack deploy"), "{error}");
}

#[test]
fn a_file_without_apps_is_refused() {
    let (_directory, path) = written("{}\n");
    let error = targets(&path, &read(&path).unwrap(), None).unwrap_err();
    assert!(error.to_string().contains("declares no apps"), "{error}");
}

#[test]
fn a_file_over_64_kib_is_refused_before_sending() {
    let padding = "#".repeat(MAX_APP_BYTES);
    let (_directory, path) = written(&format!("{APP}{padding}\n"));
    let error = targets(&path, &read(&path).unwrap(), None).unwrap_err();
    assert!(error.to_string().contains("exceeds 64 KiB"), "{error}");
    let (_directory, path) = written(&"#".repeat(grund_config::stack::MAX_FILE_BYTES + 1));
    assert!(
        read(&path)
            .unwrap_err()
            .to_string()
            .contains("exceeds 64 KiB")
    );
}
