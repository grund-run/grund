use super::*;

const STACK: &str = "stack:
  name: keystone
  services:
    db:
      template: postgres-18
      settings: {logical_replication: true, max_slot_wal_keep_size: 4 GiB}
    api:
      image: nginx
      depends_on: [db]
      secrets: {API_TOKEN: api-token, OTHER_TOKEN: api-token, SIGNING: signing-key}
";

#[test]
fn secret_targets_are_named_once_in_file_order() {
    assert_eq!(
        secret_targets(STACK).unwrap(),
        ["api/api-token", "api/signing-key"]
    );
}

#[test]
fn fields_this_release_does_not_know_are_left_for_the_instance_to_judge() {
    let newer = STACK
        .replace("max_slot_wal_keep_size", "an_option_from_a_later_release")
        .replace("depends_on", "a_service_field_from_a_later_release");
    assert!(crate::stack::parse(&newer).is_err());
    assert_eq!(secret_targets(&newer).unwrap().len(), 2);
}

#[test]
fn an_app_file_or_broken_yaml_is_not_a_stack() {
    assert!(
        secret_targets("apps:\n  web:\n    image: nginx\n")
            .unwrap()
            .is_empty()
    );
    let error = secret_targets("stack:\n  services:\n    api:\n      secrets: [x]\n").unwrap_err();
    assert!(error.path.contains("secrets"), "{error:?}");
}
