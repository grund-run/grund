use super::*;
use crate::app::file::parse_app;

#[test]
fn app_names_come_in_file_order() {
    let launch = read("apps:\n  web:\n    image: nginx\n  worker:\n    image: busybox\n").unwrap();
    assert_eq!(launch.apps, ["web", "worker"]);
    assert!(!launch.stack);
}

#[test]
fn fields_from_a_newer_instance_are_left_to_it() {
    let newer =
        "apps:\n  web:\n    image: nginx\n    a_later_field: {any: shape}\na_later_section: 1\n";
    assert!(parse_app(newer, "web").is_err());
    assert_eq!(read(newer).unwrap().apps, ["web"]);
}

#[test]
fn an_invalid_value_is_refused_by_the_shared_parser_the_instance_runs() {
    let invalid = "apps:\n  web:\n    image: nginx\n    copies: many\n";
    assert_eq!(read(invalid).unwrap().apps, ["web"]);
    let error = parse_app(invalid, "web").unwrap_err();
    assert_eq!(error.field, "apps.web.copies", "{error}");
}

#[test]
fn a_stack_file_says_so() {
    let launch = read("stack:\n  name: shop\n  services: {}\n").unwrap();
    assert!(launch.stack && launch.apps.is_empty());
}

#[test]
fn yaml_that_does_not_parse_is_refused() {
    assert!(read("apps: [unclosed\n").is_err());
    assert!(read("- a list\n").is_err());
}
