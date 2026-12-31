use grund_config::app::file::Memory;
use grund_config::app::spec::{AppSpec, MAX_COMMAND_BYTES};
use grund_config::stack::TemplateSettings;

use super::super::{find, resolve};
use super::{DEFAULT_WAL_KEEP_MIB, SETUP, WAL_KEEP};

fn logical(keep: Option<&str>) -> TemplateSettings {
    TemplateSettings {
        logical_replication: true,
        max_slot_wal_keep_size: keep.map(|keep| Memory::Text(keep.into())),
        ..Default::default()
    }
}

fn env<'a>(spec: &'a AppSpec, name: &str) -> Option<&'a str> {
    spec.env
        .iter()
        .find(|env| env.name == name)
        .map(|env| env.value.as_str())
}

fn configured(settings: Option<&TemplateSettings>, size_gib: Option<u64>) -> AppSpec {
    let template = resolve("postgres-18", settings).unwrap();
    let mut spec = template.spec(false).unwrap();
    spec.volumes[0].size_gib = size_gib;
    template.configure(&mut spec, settings);
    spec.validate().unwrap()
}

#[test]
fn omitting_or_disabling_logical_replication_keeps_the_default_spec_bytes() {
    let default = find("postgres-18").unwrap();
    let baseline = serde_json::to_vec(&default.spec(false).unwrap().validate().unwrap()).unwrap();
    for settings in [None, Some(TemplateSettings::default())] {
        let spec = configured(settings.as_ref(), None);
        assert_eq!(serde_json::to_vec(&spec).unwrap(), baseline);
    }
    let script = &default.command[2];
    assert!(
        script.ends_with(
            "exec /usr/local/bin/docker-entrypoint.sh postgres -c 'listen_addresses=*'\n"
        )
    );
    assert!(!script.contains(SETUP));
}

#[test]
fn logical_replication_changes_only_the_last_step_and_its_settings() {
    let default = find("postgres-18")
        .unwrap()
        .spec(false)
        .unwrap()
        .validate()
        .unwrap();
    let settings = logical(None);
    let spec = configured(Some(&settings), None);
    let script = &spec.command[2];
    let body = default.command[2].rsplit_once("exec ").unwrap().0;
    assert_eq!(
        script.strip_prefix(body),
        Some("eval \"$GRUND_POSTGRES_LOGICAL_SETUP\"\n")
    );
    assert!(spec.command.iter().map(String::len).sum::<usize>() <= MAX_COMMAND_BYTES);
    let setup = env(&spec, SETUP).unwrap();
    for setting in [
        "wal_level=logical",
        "max_replication_slots=10",
        "max_wal_senders=10",
    ] {
        assert!(setup.contains(&format!("-c {setting}")), "{setting}");
    }
    assert!(setup.contains("max_slot_wal_keep_size=${keep}MB"));
    assert!(setup.contains("ALTER ROLE :\"role\" WITH REPLICATION;"));
    assert!(setup.contains("GRANT CREATE ON DATABASE :\"db\" TO :\"role\";"));
    let mut rest = spec.clone();
    rest.command = default.command.clone();
    rest.env
        .retain(|env| env.name != SETUP && env.name != WAL_KEEP);
    assert_eq!(rest, default);
}

#[test]
fn the_slot_wal_limit_defaults_safely_and_follows_the_stack() {
    let settings = logical(None);
    let keep = |size_gib| configured(Some(&settings), size_gib);
    let default = DEFAULT_WAL_KEEP_MIB.to_string();
    assert_eq!(env(&keep(None), WAL_KEEP), Some(default.as_str()));
    assert_eq!(env(&keep(Some(10)), WAL_KEEP), Some(default.as_str()));
    assert_eq!(env(&keep(Some(4)), WAL_KEEP), Some("1024"));
    assert_eq!(env(&keep(Some(1)), WAL_KEEP), Some("256"));
    let chosen = logical(Some("6 GiB"));
    let spec = configured(Some(&chosen), Some(10));
    assert_eq!(env(&spec, WAL_KEEP), Some("6144"));
    let mut again = spec.clone();
    resolve("postgres-18", Some(&chosen))
        .unwrap()
        .configure(&mut again, Some(&chosen));
    assert_eq!(again, spec, "configuring twice keeps one value");
}

#[test]
fn only_postgres_18_resolves_to_the_logical_variant() {
    let settings = logical(None);
    let variant = resolve("postgres-18", Some(&settings)).unwrap();
    assert_eq!(variant.key, "postgres-18");
    assert_eq!(variant.family, "postgres");
    assert_eq!(
        variant.secret_variables,
        find("postgres-18").unwrap().secret_variables
    );
    assert_eq!(resolve("postgres", Some(&settings)), find("postgres"));
}
