use super::*;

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
