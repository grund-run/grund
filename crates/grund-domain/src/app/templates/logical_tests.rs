use grund_config::app::file::Memory;
use grund_config::app::spec::{AppSpec, MAX_COMMAND_BYTES};
use grund_config::stack::TemplateSettings;

use super::super::{find, resolve};
use super::{DEFAULT_WAL_KEEP_MIB, SERVE, SWITCH, WAL_KEEP};

const EXEC: &str = "exec /usr/local/bin/docker-entrypoint.sh postgres -c 'listen_addresses=*'\n";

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
fn the_catalogue_postgres_outside_stacks_is_unchanged() {
    for key in ["postgres", "postgres-18"] {
        let template = find(key).unwrap();
        let spec = template.spec(false).unwrap();
        assert!(spec.command[2].ends_with(EXEC), "{key}");
        assert!(!spec.command[2].contains(SERVE));
        assert!(spec.env.iter().all(|env| !env.name.starts_with("GRUND_")));
    }
    let mut seventeen = find("postgres").unwrap().spec(false).unwrap();
    let before = seventeen.clone();
    find("postgres")
        .unwrap()
        .configure(&mut seventeen, Some(&logical(None)));
    assert_eq!(seventeen, before);
}

#[test]
fn a_stack_postgres_18_serves_through_the_slot_guard_with_replication_off() {
    let catalogue = find("postgres-18")
        .unwrap()
        .spec(false)
        .unwrap()
        .validate()
        .unwrap();
    for settings in [None, Some(TemplateSettings::default())] {
        let spec = configured(settings.as_ref(), None);
        let body = catalogue.command[2].strip_suffix(EXEC).unwrap();
        assert_eq!(
            spec.command[2].strip_prefix(body),
            Some("eval \"$GRUND_POSTGRES_SERVE\"\n")
        );
        assert!(spec.command.iter().map(String::len).sum::<usize>() <= MAX_COMMAND_BYTES);
        let serve = env(&spec, SERVE).unwrap();
        assert!(serve.contains("pg_replslot"));
        assert!(serve.contains("WARNING: logical replication is off"));
        assert_eq!(env(&spec, SWITCH), None);
        assert_eq!(env(&spec, WAL_KEEP), None);
        let mut rest = spec.clone();
        rest.command = catalogue.command.clone();
        rest.env.retain(|env| env.name != SERVE);
        assert_eq!(rest, catalogue);
    }
}

#[test]
fn logical_replication_only_switches_the_serve_step_on() {
    let off = configured(None, None);
    let spec = configured(Some(&logical(None)), None);
    assert_eq!(env(&spec, SWITCH), Some("on"));
    let serve = env(&spec, SERVE).unwrap();
    for setting in [
        "wal_level=logical",
        "max_replication_slots=10",
        "max_wal_senders=10",
    ] {
        assert!(serve.contains(&format!("-c {setting}")), "{setting}");
    }
    assert!(serve.contains("max_slot_wal_keep_size=${keep}MB"));
    assert!(serve.contains("ALTER ROLE :\"role\" WITH REPLICATION;"));
    assert!(serve.contains("GRANT CREATE ON DATABASE :\"db\" TO :\"role\";"));
    let mut rest = spec.clone();
    rest.env
        .retain(|env| env.name != SWITCH && env.name != WAL_KEEP);
    assert_eq!(rest, off);
    let mut disabled = spec.clone();
    find("postgres-18").unwrap().configure(&mut disabled, None);
    assert_eq!(disabled, off, "turning it off removes the switch");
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
    find("postgres-18")
        .unwrap()
        .configure(&mut again, Some(&chosen));
    assert_eq!(again, spec, "configuring twice keeps one value");
}

#[test]
fn ci_runs_the_start_scripts_in_the_catalogues_pinned_image() {
    let ci = include_str!("../../../../../.woodpecker/ci.yaml");
    let step = ci.split("\n  postgres-template:\n").nth(1).unwrap();
    let image = format!("image: {}", find("postgres-18").unwrap().image);
    assert!(step.lines().take(8).any(|line| line.trim() == image));
    assert!(step.contains("sh tools/postgres-template-test.sh"));
}
