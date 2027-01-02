use super::*;

const LOGICAL: &str = "stack:
  name: keystone
  public: [{service: api, port: http}]
  services:
    db:
      template: postgres-18
      settings: {logical_replication: true, max_slot_wal_keep_size: 4 GiB}
    api:
      image: nginx
      ports: [{name: http, port: 80, protocol: http}]
      secrets: {API_TOKEN: api-token}
";

fn written(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("grund.yaml");
    std::fs::write(&path, text).unwrap();
    (directory, path)
}

#[test]
fn a_logical_replication_stack_is_submitted_unchanged_with_its_launch_secrets() {
    let (_directory, path) = written(LOGICAL);
    let text = read(&path).unwrap();
    assert_eq!(text, LOGICAL);
    assert!(grund_config::stack::parse(&text).is_ok());
    assert_eq!(secret_targets(&path, &text).unwrap(), ["api/api-token"]);
}

#[test]
fn settings_from_a_newer_instance_are_left_to_it() {
    let newer = LOGICAL.replace("max_slot_wal_keep_size", "a_later_option");
    let (_directory, path) = written(&newer);
    assert_eq!(read(&path).unwrap(), newer);
    assert_eq!(secret_targets(&path, &newer).unwrap(), ["api/api-token"]);
}

#[test]
fn an_invalid_value_is_refused_by_the_shared_parser_the_instance_runs() {
    let invalid = LOGICAL.replace("logical_replication: true", "logical_replication: yes");
    let (_directory, path) = written(&invalid);
    let text = read(&path).unwrap();
    let error = grund_config::stack::parse(&text).unwrap_err().to_string();
    assert!(
        error.contains("stack.services.db.settings.logical_replication")
            && error.contains("invalid boolean (true or false expected)"),
        "{error}"
    );
}

#[test]
fn a_file_over_one_mib_is_refused_before_sending() {
    let (_directory, path) = written(&"#".repeat(MAX_FILE_BYTES as usize + 1));
    assert!(
        read(&path)
            .unwrap_err()
            .to_string()
            .contains("exceeds 1 MiB")
    );
}
