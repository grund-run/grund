use super::*;

#[test]
fn jetstream_options_reject_typos_and_non_nats_services() {
    let nats = "stack:\n  name: sight\n  services:\n    bus:\n      template: nats\n      settings: {jetstream: true}\n";
    let definition = parse(nats).unwrap();
    assert!(
        definition.services["bus"]
            .settings
            .as_ref()
            .unwrap()
            .jetstream
    );
    for invalid in [
        nats.replace("jetstream", "jetsteam"),
        nats.replace("template: nats", "template: redis"),
        nats.replace("template: nats", "image: nats"),
        nats.replace("jetstream: true", "jetstream: yes"),
    ] {
        assert!(parse(&invalid).is_err());
    }
    assert_eq!(
        parse(&crate::yaml::to_string(
            &crate::app::file::read(nats).unwrap()
        ))
        .unwrap(),
        definition
    );
}

#[test]
fn admin_requires_clickhouse_and_an_explicit_sibling_dependency() {
    let text = "stack:\n  name: bootstrap\n  services:\n    clickhouse:\n      template: clickhouse\n      settings: {admin: true}\n    bootstrap:\n      image: nginx\n      depends_on: [clickhouse]\n      env:\n        ADMIN_URL: ${{ clickhouse.admin_url }}\n";
    let definition = parse(text).unwrap();
    assert!(
        definition.services["clickhouse"]
            .settings
            .as_ref()
            .unwrap()
            .admin
    );
    let (spec, _, refs) = definition.service("bootstrap", None).unwrap();
    assert!(spec.env.is_empty());
    assert_eq!(refs[0].output, "admin_url");
    for invalid in [
        text.replace("template: clickhouse", "template: nats"),
        text.replace("template: clickhouse", "template: postgres"),
        text.replace("admin: true", "admin: yes"),
        text.replace("admin: true", "admn: true"),
        text.replace("      depends_on: [clickhouse]\n", ""),
        text.replace("admin: true", "jetstream: true"),
    ] {
        assert!(parse(&invalid).is_err());
    }
}

#[test]
fn dependencies_must_be_explicit_and_acyclic_and_references_are_typed() {
    let text = "stack:\n  name: demo\n  services:\n    db:\n      image: redis\n    web:\n      image: nginx\n      depends_on: [db]\n      env:\n        DB_HOST: ${{ db.host }}\n        PLAIN: value\n";
    let definition = parse(text).unwrap();
    let (spec, settings, references) = definition.service("web", None).unwrap();
    assert!(!settings.auto_rollback);
    assert_eq!(spec.env.len(), 1);
    assert_eq!(spec.env[0].name, "PLAIN");
    assert_eq!(
        references,
        vec![ConnectionRef {
            env: "DB_HOST".into(),
            service: "db".into(),
            output: "host".into()
        }]
    );
    assert!(parse(&text.replace("      depends_on: [db]\n", "")).is_err());
    assert!(
        parse(&text.replace(
            "      image: redis\n",
            "      image: redis\n      depends_on: [web]\n"
        ))
        .is_err()
    );
    assert!(parse(&text.replace("${{ db.host }}", "prefix-${{ db.host }}")).is_err());
}

#[test]
fn escaped_connection_openers_remain_literal_without_a_sibling_binding() {
    let text = SIMPLE.replace(
        "      image: nginx",
        "      image: nginx\n      env:\n        LITERAL: '$${{ missing.url }}'",
    );
    let definition = parse(&text).unwrap();
    let (spec, _, references) = definition.service("web", None).unwrap();
    assert!(references.is_empty());
    assert_eq!(spec.env[0].value, "${{ missing.url }}");
}
