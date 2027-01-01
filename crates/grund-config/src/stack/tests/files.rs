use super::*;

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
fn a_service_volume_names_requires_and_reclaims_the_volume_it_claims() {
    let text = SIMPLE.replace(
        "      image: nginx",
        "      image: nginx\n      volumes:\n        data: {path: /data, name: shop-data, existing: true, reclaim: delete}",
    );
    let (spec, _, _) = parse(&text).unwrap().service("web", None).unwrap();
    assert_eq!(spec.volumes[0].claim.as_deref(), Some("shop-data"));
    assert!(spec.volumes[0].existing);
    assert_eq!(
        spec.volumes[0].reclaim,
        Some(crate::app::spec::Reclaim::Delete)
    );
    let plain = SIMPLE.replace(
        "      image: nginx",
        "      image: nginx\n      volumes:\n        data: {path: /data}",
    );
    let (spec, _, _) = parse(&plain).unwrap().service("web", None).unwrap();
    assert_eq!(
        (
            spec.volumes[0].claim.as_deref(),
            spec.volumes[0].existing,
            spec.volumes[0].reclaim
        ),
        (None, false, None)
    );
    assert!(parse(&text.replace("reclaim: delete", "reclaim: never")).is_err());
}
