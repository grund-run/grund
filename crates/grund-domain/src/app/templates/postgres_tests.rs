use super::*;
use grund_config::app::spec::ImageReference;

#[test]
fn postgres_stops_with_a_fast_shutdown_so_pooled_sessions_cannot_hold_it_until_sigkill() {
    for key in ["postgres", "postgres-18"] {
        let spec = find(key).unwrap().spec(false).unwrap().validate().unwrap();
        assert_eq!(spec.stop.signal, "SIGINT");
        assert!(spec.stop.grace_seconds > StopSpec::default().grace_seconds);
    }
    for template in CATALOGUE.iter().filter(|t| t.family != "postgres") {
        if let Some(spec) = template.spec(false) {
            assert_eq!(spec.stop, StopSpec::default(), "{}", template.key);
        }
    }
}

#[test]
fn each_postgres_major_is_pinned_and_differs_only_in_image_so_a_service_can_move_between_them() {
    let majors: Vec<_> = CATALOGUE
        .iter()
        .filter(|t| t.family == "postgres")
        .collect();
    assert_eq!(
        majors.iter().map(|t| t.major.unwrap()).collect::<Vec<_>>(),
        ["17", "18"]
    );
    let base = majors[0].spec(false).unwrap();
    for template in &majors {
        let reference = ImageReference::parse(template.image).unwrap();
        assert!(
            reference
                .tag
                .unwrap()
                .starts_with(&format!("{}.", template.major.unwrap()))
        );
        let mut spec = template.spec(false).unwrap();
        assert_eq!(template.secret_variables, majors[0].secret_variables);
        spec.image = base.image.clone();
        assert_eq!(spec, base, "{}", template.key);
    }
    assert_eq!(family("postgres-18"), Some("postgres"));
    assert_eq!(family("redis"), Some("redis"));
    assert_eq!(family("mysql"), None);
    for template in CATALOGUE.iter().filter(|t| t.family != "postgres") {
        assert_eq!(template.family, template.key);
        assert_eq!(template.major, None);
    }
}

#[test]
fn postgres_initializes_below_the_volume_root_so_a_filesystem_can_have_lost_found() {
    for key in ["postgres", "postgres-18"] {
        let template = find(key).unwrap();
        let spec = template.spec(false).unwrap();
        let root = template.storage.unwrap().path;
        assert_eq!(spec.volumes[0].path, root);
        let pgdata = spec.env.iter().find(|env| env.name == "PGDATA").unwrap();
        assert_eq!(
            pgdata.value,
            format!("{root}/pgdata"),
            "{key} overrides the image's PGDATA"
        );
        assert!(
            spec.command[2].contains(&format!("\nroot={root}\n")),
            "{key} chowns its mount"
        );
    }
}
