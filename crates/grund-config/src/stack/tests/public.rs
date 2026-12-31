use super::*;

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
