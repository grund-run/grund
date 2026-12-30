use super::*;

const SIMPLE: &str = "stack:\n  name: demo\n  services:\n    web:\n      image: nginx\n";

const PUBLIC_SERVICES: &str = "stack:
  name: frontend
  services:
    web:
      image: nginx
      ports:
        - {name: http, port: 80, protocol: http}
        - {name: admin, port: 8081, protocol: http}
    api:
      image: nginx
      ports:
        - {name: rpc, port: 8080, protocol: h2c}
        - {name: debug, port: 9000, protocol: tcp}
    internal:
      image: nginx
      ports:
        - {name: http, port: 8080, protocol: http}
";

fn public_stack(targets: &str) -> String {
    PUBLIC_SERVICES.replace("  services:", &format!("  public: {targets}\n  services:"))
}

#[test]
fn public_lists_expose_each_selected_http_port_and_leave_every_other_port_private() {
    let definition = parse(&public_stack(
        "[{service: web, port: http}, {service: api, port: rpc}]",
    ))
    .unwrap();
    assert_eq!(definition.public.len(), 2);
    for (service, expected) in [
        ("web", vec![true, false]),
        ("api", vec![true, false]),
        ("internal", vec![false]),
    ] {
        let (spec, _, _) = definition.service(service, None).unwrap();
        assert_eq!(
            spec.ports
                .iter()
                .map(|port| port.public)
                .collect::<Vec<_>>(),
            expected,
            "{service}"
        );
    }
    let serialized = crate::yaml::to_string(&file::GrundFile {
        apps: IndexMap::new(),
        stack: Some(definition.clone()),
    });
    assert_eq!(parse(&serialized).unwrap(), definition);
    assert!(serde_json::to_value(&definition).unwrap()["public"].is_array());
}

#[test]
fn a_single_public_target_retains_legacy_serialized_bytes_regardless_of_input_shape() {
    let legacy = parse(&public_stack("{service: web, port: http}")).unwrap();
    let list = parse(&public_stack("[{service: web, port: http}]")).unwrap();
    assert_eq!(legacy, list);
    let private = parse(PUBLIC_SERVICES).unwrap();
    let expected = serde_json::to_string(&private).unwrap().replacen(
        "\"services\":",
        "\"public\":{\"service\":\"web\",\"port\":\"http\"},\"services\":",
        1,
    );
    assert_eq!(serde_json::to_string(&legacy).unwrap(), expected);
    assert_eq!(serde_json::to_string(&list).unwrap(), expected);
    assert_eq!(
        legacy.service("web", None).unwrap(),
        list.service("web", None).unwrap()
    );
    let empty = parse(&public_stack("[]")).unwrap();
    assert_eq!(empty, private);
    assert_eq!(
        serde_json::to_vec(&empty).unwrap(),
        serde_json::to_vec(&private).unwrap()
    );
    for service in private.services.keys() {
        assert!(
            private
                .service(service, None)
                .unwrap()
                .0
                .ports
                .iter()
                .all(|port| !port.public)
        );
    }
}

#[test]
fn public_lists_refuse_duplicate_services_and_non_http_or_undeclared_targets() {
    for target in ["{service: web, port: http}", "{service: web, port: admin}"] {
        let error = parse(&public_stack(&format!(
            "[{{service: web, port: http}}, {target}]"
        )))
        .unwrap_err();
        assert_eq!(error.field, "stack.public[1].service");
        assert!(error.problem.contains("each service only once"));
    }
    for (target, field) in [
        ("{service: missing, port: http}", "service"),
        ("{service: api, port: missing}", "port"),
        ("{service: api, port: debug}", "port"),
        ("{service: api, port: ''}", "port"),
    ] {
        let error = parse(&public_stack(&format!(
            "[{{service: web, port: http}}, {target}]"
        )))
        .unwrap_err();
        assert_eq!(error.field, format!("stack.public[1].{field}"));
    }
    assert!(parse(&public_stack("[{service: web, port: http, public: true}]")).is_err());
}

#[test]
fn template_expansion_clears_catalogue_public_defaults_and_validates_selected_ports() {
    let text = public_stack(
            "[{service: web, port: http}, {service: api, port: rpc}]",
        )
        .replace(
            "      image: nginx\n      ports:\n        - {name: rpc, port: 8080, protocol: h2c}\n        - {name: debug, port: 9000, protocol: tcp}",
            "      template: api",
        );
    let catalogue = file::parse_app(
            "apps:\n  api:\n    image: nginx\n    ports:\n      - {name: rpc, port: 8080, protocol: h2c}\n      - {name: admin, port: 9000, protocol: http, public: true}\n",
            "api",
        )
        .unwrap()
        .spec;
    let definition = parse(&text).unwrap();
    let (spec, _, _) = definition.service("api", Some(catalogue.clone())).unwrap();
    assert_eq!(
        spec.ports
            .iter()
            .map(|port| port.public)
            .collect::<Vec<_>>(),
        [true, false]
    );
    let mut private = definition.clone();
    private.public.clear();
    assert!(
        private
            .service("api", Some(catalogue.clone()))
            .unwrap()
            .0
            .ports
            .iter()
            .all(|port| !port.public)
    );
    for port in ["missing", "rpc"] {
        let mut invalid = definition.clone();
        invalid.public[1].port = port.into();
        let mut catalogue = catalogue.clone();
        if port == "rpc" {
            catalogue.ports[0].protocol = Protocol::Tcp;
        }
        let error = invalid.service("api", Some(catalogue)).unwrap_err();
        assert_eq!(error.field, "stack.public[1].port");
    }
    assert!(parse(&text.replace("port: rpc}", "port: ''}")).is_err());
}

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
fn stack_and_app_files_remain_distinct_and_may_not_be_mixed() {
    assert!(parse(SIMPLE).is_ok());
    let error = file::parse_app(SIMPLE, "web").unwrap_err();
    assert!(error.problem.contains("grund stack deploy"));
    assert!(parse(&format!("apps: {{}}\n{SIMPLE}")).is_err());
    assert!(file::parse_app("apps:\n  web:\n    image: nginx\n", "web").is_ok());
    assert!(parse("apps:\n  web:\n    image: nginx\n").is_err());
}

#[test]
fn raw_stack_limit_is_one_mebibyte_while_app_limit_remains_64_kibibytes() {
    let mut stack = SIMPLE.to_string();
    stack.push('#');
    stack.extend(std::iter::repeat_n('x', MAX_FILE_BYTES - stack.len()));
    assert_eq!(stack.len(), MAX_FILE_BYTES);
    assert!(parse(&stack).is_ok());
    stack.push('x');
    assert!(parse(&stack).is_err());
    let mut app = "apps:\n  web:\n    image: nginx\n#".to_string();
    app.extend(std::iter::repeat_n('x', file::MAX_FILE_BYTES - app.len()));
    assert!(file::parse_app(&app, "web").is_ok());
    app.push('x');
    assert!(file::parse_app(&app, "web").is_err());
    assert!(validate_expanded(&"x".repeat(MAX_FILE_BYTES)).is_err());
}

#[test]
fn stack_placement_never_requests_hosted_machine_rental() {
    for (placement, accepted) in [
        ("", true),
        ("  placement: {kind: own}\n", true),
        ("  placement: {kind: hosted}\n", false),
    ] {
        let text =
            format!("stack:\n  name: demo\n{placement}  services:\n    web:\n      image: nginx\n");
        assert_eq!(parse(&text).is_ok(), accepted);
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

#[test]
fn strict_rolling_rejects_a_policy_that_cannot_start_a_successor() {
    let text = SIMPLE.replace(
        "      image: nginx",
        "      image: nginx\n      copies: 2\n      release: {max_surge: 0, max_unavailable: 1}",
    );
    let error = parse(&text).unwrap_err();
    assert_eq!(error.field, "stack.services.web.release.max_surge");
}

#[test]
fn duplicate_and_unknown_keys_and_service_public_flags_are_refused() {
    for text in [
            SIMPLE.replace("      image: nginx", "      image: nginx\n      unknown: true"),
            SIMPLE.replace("      image: nginx", "      image: nginx\n      image: redis"),
            SIMPLE.replace("      image: nginx", "      image: nginx\n      env:\n        KEY: one\n        KEY: two"),
            SIMPLE.replace("      image: nginx", "      image: nginx\n      volumes:\n        data: {path: /data}\n        data: {path: /other}"),
            SIMPLE.replace("      image: nginx", "      image: nginx\n    web:\n      image: redis"),
            SIMPLE.replace("      image: nginx", "      image: nginx\n      ports: [{name: http, port: 80, public: false}]"),
            SIMPLE.replace("      image: nginx", "      image: nginx\n      machines: []"),
        ] {
            assert!(parse(&text).is_err(), "{text}");
        }
}

#[test]
fn public_targets_and_exclusive_copy_bounds_are_checked_before_effects() {
    assert!(parse(&SIMPLE.replace("name: demo", "name: machines")).is_err());
    assert!(
        parse(&SIMPLE.replace(
            "  services:",
            "  public: {service: web, port: missing}\n  services:"
        ))
        .is_err()
    );
    assert!(
        parse(&SIMPLE.replace(
            "      image: nginx",
            "      image: nginx\n      copies: 2\n      restart: exclusive"
        ))
        .is_err()
    );
    assert!(
        parse(&SIMPLE.replace(
            "      image: nginx",
            "      image: nginx\n      restart: exclusive\n      release: {max_surge: 1}"
        ))
        .is_err()
    );
    let mut definition = parse(SIMPLE).unwrap();
    let service = definition.services["web"].clone();
    for index in 0..MAX_SERVICES {
        definition
            .services
            .insert(format!("service-{index}"), service.clone());
    }
    assert!(definition.validate().is_err());
}

#[test]
fn only_the_selected_service_port_is_public() {
    let mut definition = parse(
            "stack:\n  name: frontend\n  public: {service: web, port: http}\n  services:\n    web:\n      image: nginx\n      ports:\n        - {name: http, port: 80, protocol: http}\n        - {name: admin, port: 8081, protocol: http}\n    backend:\n      image: nginx\n      ports:\n        - {name: http, port: 8080, protocol: http}\n",
        )
        .unwrap();
    let public_ports = |definition: &Definition, service: &str| {
        definition
            .service(service, None)
            .unwrap()
            .0
            .ports
            .into_iter()
            .filter(|port| port.public)
            .map(|port| port.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(public_ports(&definition, "web"), ["http"]);
    assert!(public_ports(&definition, "backend").is_empty());
    definition.public = vec![PublicTarget {
        service: "backend".into(),
        port: "http".into(),
        hosts: Vec::new(),
    }];
    assert!(public_ports(&definition, "web").is_empty());
    assert_eq!(public_ports(&definition, "backend"), ["http"]);
    definition.public.clear();
    assert!(public_ports(&definition, "web").is_empty());
    assert!(public_ports(&definition, "backend").is_empty());
}

#[test]
fn templates_require_catalogue_expansion_and_only_allow_backup_policy_overlays() {
    let text = SIMPLE.replace(
        "      image: nginx",
        "      template: postgres\n      volumes:\n        data:\n          backup: daily",
    );
    let definition = parse(&text).unwrap();
    assert!(definition.service("web", None).is_err());
    assert!(
        parse(&text.replace("backup: daily", "backup: daily\n          path: /changed")).is_err()
    );
    assert!(
        parse(&text.replace(
            "template: postgres",
            "template: postgres\n      env: {PASSWORD: no}"
        ))
        .is_err()
    );
    assert!(
        parse(&text.replace(
            "template: postgres",
            "template: postgres\n      image: postgres"
        ))
        .is_err()
    );
    assert_eq!(
        parse(&crate::yaml::to_string(&file::GrundFile {
            apps: IndexMap::new(),
            stack: Some(definition.clone())
        }))
        .unwrap(),
        definition
    );
    let catalogue = file::parse_app("apps:\n  db:\n    image: postgres\n    resources: {memory: 1 GiB, cpu: 0.5}\n    volumes:\n      data: {path: /var/lib/postgresql/data}\n    ports: [{name: postgres, port: 5432, protocol: tcp}]\n    check: {tcp: 5432}\n", "db").unwrap().spec;
    let definition = parse(&text.replace(
        "template: postgres",
        "template: postgres\n      resources: {cpu: 0.25}",
    ))
    .unwrap();
    let (spec, settings, _) = definition.service("web", Some(catalogue)).unwrap();
    assert_eq!(spec.memory_mib, 1024);
    assert_eq!(spec.cpu_millis, 250);
    assert!(spec.volumes[0].backup);
    assert_eq!(spec.volumes[0].path, "/var/lib/postgresql/data");
    assert_eq!(settings.copies, 1);
    assert_eq!(
        definition.services["web"].restart(&spec),
        Restart::Exclusive
    );
    let definition = parse(&SIMPLE.replace("image: nginx", "template: nginx")).unwrap();
    let catalogue = file::parse_app("apps:\n  web:\n    image: nginx\n", "web")
        .unwrap()
        .spec;
    let (spec, _, _) = definition.service("web", Some(catalogue)).unwrap();
    assert_eq!(definition.services["web"].restart(&spec), Restart::Rolling);
}

#[test]
fn a_template_data_volume_selection_preserves_the_canonical_mount_and_single_writer() {
    let definition = parse(
            "stack:\n  name: recovery\n  services:\n    storage:\n      template: seaweedfs\n      data_volume: data-restored\n      volumes:\n        data: {backup: daily}\n",
        ).unwrap();
    let catalogue = file::parse_app(
        "apps:\n  storage:\n    image: storage\n    volumes:\n      data: {path: /data}\n",
        "storage",
    )
    .unwrap()
    .spec;
    let (spec, settings, _) = definition.service("storage", Some(catalogue)).unwrap();
    assert_eq!(spec.volumes[0].name, "data-restored");
    assert_eq!(spec.volumes[0].path, "/data");
    assert!(spec.volumes[0].source.is_none());
    assert!(spec.volumes[0].backup);
    assert_eq!(settings.copies, 1);
    assert_eq!(
        definition.services["storage"].restart(&spec),
        Restart::Exclusive
    );
    for replacement in [
        "/other",
        "other/data",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert!(
            parse(
                &crate::yaml::to_string(&file::GrundFile {
                    apps: IndexMap::new(),
                    stack: Some(definition.clone()),
                })
                .replace("data-restored", replacement)
            )
            .is_err()
        );
    }
    assert!(
        parse(&SIMPLE.replace(
            "image: nginx",
            "image: nginx\n      data_volume: data-restored"
        ))
        .is_err()
    );
    let no_storage = parse("stack:\n  name: recovery\n  services:\n    storage:\n      template: nats\n      data_volume: data-restored\n").unwrap();
    let catalogue = file::parse_app("apps:\n  storage:\n    image: nats\n", "storage")
        .unwrap()
        .spec;
    assert!(no_storage.service("storage", Some(catalogue)).is_err());
}
