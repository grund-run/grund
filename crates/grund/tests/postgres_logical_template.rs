#[allow(dead_code)]
mod template_support;

use std::{
    thread,
    time::{Duration, Instant},
};

use grund_config::stack::TemplateSettings;
use grund_domain::app::templates;
use template_support::{Fixture, Mount};

const LOGICAL: TemplateSettings = TemplateSettings {
    jetstream: false,
    admin: false,
    logical_replication: true,
    max_slot_wal_keep_size: None,
};

#[test]
#[ignore = "requires Linux bridge access, Docker, and the catalogue's pinned PostgreSQL 18 image already provisioned locally"]
fn logical_replication_on_an_existing_database_creates_a_slot_that_turning_it_off_keeps() {
    let plain = templates::resolve("postgres-18", None).expect("PostgreSQL 18 exists");
    let mut fixture = Fixture::new(plain, &[]);
    fixture.start(Some(Mount::Writable));
    wait_until_listening(&fixture);
    assert_eq!(query(&fixture, "SHOW wal_level"), "replica");
    query(
        &fixture,
        "CREATE TABLE orders (id int PRIMARY KEY, note text); \
         INSERT INTO orders VALUES (1, 'before'); ALTER ROLE grund NOREPLICATION",
    );

    fixture.remove_copy();
    fixture.settings = Some(LOGICAL);
    fixture.start(Some(Mount::Writable));
    wait_until_listening(&fixture);
    assert_eq!(
        query(
            &fixture,
            "SELECT string_agg(name || '=' || setting, ',' ORDER BY name) FROM pg_settings \
             WHERE name IN ('wal_level', 'max_replication_slots', 'max_wal_senders', 'max_slot_wal_keep_size')",
        ),
        "max_replication_slots=10,max_slot_wal_keep_size=2048,max_wal_senders=10,wal_level=logical",
    );
    assert_eq!(
        query(
            &fixture,
            "SELECT rolreplication FROM pg_roles WHERE rolname = current_user"
        ),
        "t",
        "the start granted REPLICATION back to the app's role: {}",
        fixture.logs(),
    );
    query(&fixture, "CREATE PUBLICATION mire FOR TABLE orders");
    query(
        &fixture,
        "SELECT pg_create_logical_replication_slot('mire_sagas', 'pgoutput')",
    );
    query(&fixture, "INSERT INTO orders VALUES (2, 'after')");
    let changes = query(
        &fixture,
        "SELECT count(*) FROM pg_logical_slot_peek_binary_changes('mire_sagas', NULL, NULL, \
         'proto_version', '1', 'publication_names', 'mire')",
    );
    assert!(
        changes.parse::<u32>().unwrap() > 0,
        "the slot decodes the insert"
    );

    fixture.remove_copy();
    fixture.start(Some(Mount::Writable));
    wait_until_listening(&fixture);
    assert_eq!(
        query(
            &fixture,
            "SELECT slot_name || ':' || wal_status FROM pg_replication_slots"
        ),
        "mire_sagas:reserved",
        "the slot and its retained WAL survive a restart",
    );
    assert_eq!(query(&fixture, "SELECT count(*) FROM orders"), "2");

    fixture.remove_copy();
    fixture.settings = None;
    fixture.start(Some(Mount::Writable));
    wait_until_listening(&fixture);
    assert_eq!(
        query(&fixture, "SHOW wal_level"),
        "logical",
        "a kept slot keeps logical WAL"
    );
    assert!(
        fixture.logs().contains(
            "WARNING: logical replication is off, but replication slots exist: mire_sagas"
        ),
        "the start names the kept slot: {}",
        fixture.logs(),
    );
}

#[test]
#[ignore = "requires Linux bridge access, Docker, and the catalogue's pinned PostgreSQL 18 image already provisioned locally"]
fn a_database_without_the_option_keeps_replica_wal_and_refuses_logical_slots() {
    let plain = templates::resolve("postgres-18", Some(&TemplateSettings::default())).unwrap();
    assert_eq!(plain, templates::find("postgres-18").unwrap());
    let mut fixture = Fixture::new(plain, &[]);
    fixture.start(Some(Mount::Writable));
    wait_until_listening(&fixture);
    assert_eq!(query(&fixture, "SHOW wal_level"), "replica");
    assert_eq!(query(&fixture, "SHOW max_slot_wal_keep_size"), "-1");
    let refused = client(
        &fixture,
        "SELECT pg_create_logical_replication_slot('mire_sagas', 'pgoutput')",
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("wal_level"));
}

fn client(fixture: &Fixture, sql: &str) -> std::process::Output {
    fixture.exec(&[
        "/bin/sh",
        "-ec",
        r#"export PGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=2
exec psql -X -w -v ON_ERROR_STOP=1 -At -h "$1" -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$2""#,
        "psql",
        &fixture.address,
        sql,
    ])
}

fn query(fixture: &Fixture, sql: &str) -> String {
    fixture.successful(client(fixture, sql), sql)
}

fn wait_until_listening(fixture: &Fixture) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !fixture
        .exec(&["pg_isready", "-h", &fixture.address, "-t", "1"])
        .status
        .success()
    {
        assert!(
            Instant::now() < deadline,
            "PostgreSQL did not listen: {}",
            fixture.logs()
        );
        thread::sleep(Duration::from_millis(250));
    }
}
