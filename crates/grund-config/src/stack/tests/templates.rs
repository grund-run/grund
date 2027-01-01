use super::*;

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

#[test]
fn a_template_data_volume_may_name_require_and_reclaim_its_volume() {
    let text = SIMPLE.replace(
        "      image: nginx",
        "      template: postgres\n      volumes:\n        data:\n          name: shop-db\n          existing: true\n          reclaim: delete",
    );
    let catalogue = file::parse_app("apps:\n  db:\n    image: postgres\n    resources: {memory: 1 GiB, cpu: 0.5}\n    volumes:\n      data: {path: /var/lib/postgresql/data}\n", "db").unwrap().spec;
    let (spec, _, _) = parse(&text)
        .unwrap()
        .service("web", Some(catalogue))
        .unwrap();
    assert_eq!(spec.volumes[0].claim.as_deref(), Some("shop-db"));
    assert!(spec.volumes[0].existing);
    assert_eq!(
        spec.volumes[0].reclaim,
        Some(crate::app::spec::Reclaim::Delete)
    );
    assert_eq!(spec.volumes[0].path, "/var/lib/postgresql/data");
}
