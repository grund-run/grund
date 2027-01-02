use crate::stack::parse;

const LOGICAL: &str = "stack:\n  name: keystone\n  services:\n    db:\n      template: postgres-18\n      settings: {logical_replication: true}\n";

fn settings(text: &str) -> super::TemplateSettings {
    parse(text).unwrap().services["db"]
        .settings
        .clone()
        .unwrap()
}

#[test]
fn logical_replication_is_a_postgres_18_option_and_omission_keeps_it_off() {
    assert!(settings(LOGICAL).logical_replication);
    assert_eq!(settings(LOGICAL).max_slot_wal_keep_size_mib(), None);
    let plain =
        parse(&LOGICAL.replace("      settings: {logical_replication: true}\n", "")).unwrap();
    assert_eq!(plain.services["db"].settings, None);
    let off = settings(&LOGICAL.replace("true", "false"));
    assert_eq!(off, super::TemplateSettings::default());
    for refused in [
        LOGICAL.replace("postgres-18", "postgres"),
        LOGICAL.replace("postgres-18", "redis"),
        LOGICAL.replace("postgres-18", "nats"),
        LOGICAL.replace("logical_replication", "logical_replicaton"),
        LOGICAL.replace("true", "yes"),
        LOGICAL.replace("logical_replication: true", "jetstream: true"),
        LOGICAL.replace("logical_replication: true", "admin: true"),
    ] {
        assert!(parse(&refused).is_err(), "{refused}");
    }
}

#[test]
fn the_slot_wal_limit_is_bounded_and_needs_logical_replication() {
    let with = |value: &str| {
        LOGICAL.replace(
            "logical_replication: true}",
            &format!("logical_replication: true, max_slot_wal_keep_size: {value}}}"),
        )
    };
    for (value, mib) in [
        ("4 GiB", 4096),
        ("512 MiB", 512),
        ("64", 64),
        ("1024 GiB", 1 << 20),
    ] {
        assert_eq!(
            settings(&with(value)).max_slot_wal_keep_size_mib(),
            Some(mib)
        );
    }
    for value in ["63 MiB", "1025 GiB", "-1", "4 TB", "lots"] {
        let error = parse(&with(value)).unwrap_err();
        assert!(
            error.field.contains("max_slot_wal_keep_size"),
            "{value}: {error:?}"
        );
    }
    let alone = LOGICAL.replace("logical_replication: true", "max_slot_wal_keep_size: 4 GiB");
    assert_eq!(
        parse(&alone).unwrap_err().field,
        "stack.services.db.settings.max_slot_wal_keep_size"
    );
}

#[test]
fn logical_settings_round_trip_through_the_written_file() {
    let text = LOGICAL.replace("true}", "true, max_slot_wal_keep_size: 8 GiB}");
    let definition = parse(&text).unwrap();
    let written = crate::yaml::to_string(&crate::app::file::read(&text).unwrap());
    assert_eq!(parse(&written).unwrap(), definition);
}

#[test]
fn a_non_boolean_logical_replication_names_the_field_and_what_it_expects() {
    for value in ["yes", "1", "on"] {
        let error = parse(&LOGICAL.replace("true", value)).unwrap_err();
        assert_eq!(
            error.field, "stack.services.db.settings.logical_replication",
            "{value}: {error:?}"
        );
        assert!(
            error
                .problem
                .contains("invalid boolean (true or false expected)"),
            "{value}: {error:?}"
        );
    }
}
