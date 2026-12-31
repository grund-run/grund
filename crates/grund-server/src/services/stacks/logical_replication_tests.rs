use super::*;

const SWITCH: &str = "GRUND_POSTGRES_LOGICAL_REPLICATION";
const WAL_KEEP: &str = "GRUND_POSTGRES_MAX_SLOT_WAL_KEEP_SIZE";

fn expand(settings: &str) -> grund_config::app::spec::AppSpec {
    let yaml = format!(
        "stack:\n  name: keystone\n  services:\n    db:\n      template: postgres-18\n{settings}"
    );
    let definition = stack::parse(&yaml).unwrap();
    let template = grund_domain::app::templates::resolve(
        "postgres-18",
        definition.services["db"].settings.as_ref(),
    )
    .unwrap();
    expand_service(&definition, "db", Some(template), None)
        .unwrap()
        .0
}

fn env<'a>(spec: &'a grund_config::app::spec::AppSpec, name: &str) -> Option<&'a str> {
    spec.env
        .iter()
        .find(|env| env.name == name)
        .map(|env| env.value.as_str())
}

#[test]
fn a_stack_without_logical_replication_expands_to_the_slot_guarded_start() {
    let plain = expand("");
    let off = expand("      settings: {logical_replication: false}\n");
    assert_eq!(off, plain);
    assert_eq!(env(&plain, SWITCH), None);
    assert_eq!(env(&plain, WAL_KEEP), None);
    assert!(plain.command[2].ends_with("eval \"$GRUND_POSTGRES_SERVE\"\n"));
    assert!(
        env(&plain, "GRUND_POSTGRES_SERVE")
            .unwrap()
            .contains("pg_replslot")
    );
}

#[test]
fn logical_replication_expands_with_a_bounded_slot_wal_limit() {
    let enabled = "      settings: {logical_replication: true}\n";
    let local = expand(enabled);
    assert_eq!(env(&local, SWITCH), Some("on"));
    assert_eq!(env(&local, WAL_KEEP), Some("2048"));
    assert!(local.volumes[0].size_gib.is_none());
    let chosen =
        expand("      settings: {logical_replication: true, max_slot_wal_keep_size: 5 GiB}\n");
    assert_eq!(env(&chosen, WAL_KEEP), Some("5120"));
    assert_eq!(chosen.secrets, local.secrets);
    assert_eq!(chosen.volumes, local.volumes);
}
