use super::{EditError, Mount, attach, detach};

const FILE: &str = "# shop\nstack:\n  name: shop\n  services:\n    web:\n      image: nginx:1 # pinned\n      resources:\n        memory: 64 MiB\n\n    db:\n      image: postgres:17\n      volumes:\n        data:\n          path: /var/lib/postgresql/data\n";

fn at<'a>(service: &'a str, mount: &'a str) -> Mount<'a> {
    Mount { service, mount }
}

#[test]
fn attaching_adds_a_volumes_block_and_keeps_every_comment() {
    let edited = attach(FILE, at("web", "uploads"), "shop-uploads", "/srv/uploads").unwrap();
    assert!(edited.starts_with("# shop\n"), "{edited}");
    assert!(edited.contains("image: nginx:1 # pinned\n"), "{edited}");
    assert!(
        edited.contains("        memory: 64 MiB\n      volumes:\n        uploads:\n          path: /srv/uploads\n          name: shop-uploads\n          existing: true\n\n    db:"),
        "{edited}"
    );
}

#[test]
fn attaching_beside_an_existing_mount_appends_to_its_block() {
    let edited = attach(FILE, at("db", "wal"), "null", "/wal").unwrap();
    assert!(
        edited.ends_with("          path: /var/lib/postgresql/data\n        wal:\n          path: /wal\n          name: \"null\"\n          existing: true\n"),
        "{edited}"
    );
}

#[test]
fn detaching_removes_the_entry_and_an_emptied_volumes_key() {
    let edited = attach(FILE, at("db", "wal"), "shop-wal", "/wal").unwrap();
    assert_eq!(detach(&edited, at("db", "wal")).unwrap(), FILE);
    let bare = detach(FILE, at("db", "data")).unwrap();
    assert!(
        bare.ends_with("    db:\n      image: postgres:17\n"),
        "{bare}"
    );
}

#[test]
fn an_unknown_target_or_an_unsupported_layout_is_refused() {
    let missing = attach(FILE, at("cache", "data"), "x", "/x");
    assert_eq!(missing, Err(EditError::NoService("cache".into())));
    let taken = attach(FILE, at("db", "data"), "x", "/x");
    assert!(matches!(taken, Err(EditError::MountTaken { .. })));
    assert!(matches!(
        detach(FILE, at("web", "data")),
        Err(EditError::NoMount { .. })
    ));
    let flow = FILE.replace(
        "      volumes:\n        data:\n          path: /var/lib/postgresql/data\n",
        "      volumes: {data: {path: /var/lib/postgresql/data}}\n",
    );
    assert_eq!(
        attach(&flow, at("db", "wal"), "x", "/wal"),
        Err(EditError::Unsupported)
    );
    assert_eq!(detach(&flow, at("db", "data")), Err(EditError::Unsupported));
}

#[test]
fn a_file_indented_by_four_spaces_keeps_its_indentation() {
    let wide = "stack:\n    name: shop\n    services:\n        web:\n            image: nginx:1\n";
    let edited = attach(wide, at("web", "data"), "shop-data", "/data").unwrap();
    assert_eq!(
        edited,
        format!(
            "{wide}            volumes:\n                data:\n                    path: /data\n                    name: shop-data\n                    existing: true\n"
        )
    );
    assert_eq!(detach(&edited, at("web", "data")).unwrap(), wide);
}

#[test]
fn detaching_one_of_two_mounts_keeps_the_other_and_its_comments() {
    let two = FILE.replace(
        "          path: /var/lib/postgresql/data\n",
        "          path: /var/lib/postgresql/data\n        # write-ahead log\n        wal:\n          path: /wal\n",
    );
    let edited = detach(&two, at("db", "wal")).unwrap();
    assert!(
        edited.contains("        data:\n          path: /var/lib/postgresql/data\n"),
        "{edited}"
    );
    assert!(edited.contains("# write-ahead log"), "{edited}");
    assert!(!edited.contains("wal:"), "{edited}");
    let first = detach(&two, at("db", "data")).unwrap();
    assert!(
        first.contains("      volumes:\n        # write-ahead log\n        wal:\n"),
        "{first}"
    );
}

#[test]
fn a_template_service_claims_its_data_volume_at_the_templates_path() {
    let templated = "stack:\n  name: shop\n  services:\n    db:\n      template: postgres\n";
    let edited = attach(templated, at("db", "data"), "shop-data", "/ignored").unwrap();
    assert_eq!(
        edited,
        format!(
            "{templated}      volumes:\n        data:\n          name: shop-data\n          existing: true\n"
        )
    );
    let other = attach(templated, at("db", "wal"), "shop-wal", "/wal");
    assert_eq!(other, Err(EditError::Unsupported));
}

#[test]
fn a_file_without_a_final_newline_or_with_a_trailing_comment_is_edited_in_place() {
    let bare = FILE.trim_end_matches('\n');
    let edited = attach(bare, at("web", "data"), "shop-data", "/data").unwrap();
    assert!(edited.ends_with("postgresql/data\n"), "{edited}");
    let commented = format!("{FILE}# end of file\n");
    let edited = attach(&commented, at("db", "wal"), "shop-wal", "/wal").unwrap();
    assert!(
        edited.ends_with("          existing: true\n# end of file\n"),
        "{edited}"
    );
}
