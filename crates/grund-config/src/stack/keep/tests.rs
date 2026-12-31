use super::plan;

fn service(name: &str, extra: &str) -> String {
    format!("    {name}:\n      image: registry.example/{name}:1\n{extra}")
}

fn file(services: &[String]) -> String {
    format!("stack:\n  name: shop\n  services:\n{}", services.concat())
}

#[test]
fn an_omitted_service_is_removed_and_a_listed_one_is_left_alone() {
    let current = file(&[service("web", ""), service("worker", "")]);
    let next = file(&[service("web", "")]);
    let plan = plan(&current, &next).unwrap();
    assert_eq!(plan.yaml, next, "nothing kept sends the file verbatim");
    assert_eq!(plan.removed, ["worker"]);
    assert!(plan.kept.is_empty());
    let same = super::plan(&current, &current).unwrap();
    assert!(same.removed.is_empty() && same.kept.is_empty());
}

#[test]
fn an_omitted_service_marked_prune_false_is_kept_as_it_was() {
    let current = file(&[
        service("web", ""),
        service("db", "      prune: false\n      env:\n        MODE: '1'\n"),
        service("worker", ""),
    ]);
    let next = file(&[service("web", "")]);
    let plan = plan(&current, &next).unwrap();
    assert_eq!(plan.kept, ["db"]);
    assert_eq!(plan.removed, ["worker"]);
    let definition = crate::stack::parse(&plan.yaml).unwrap();
    let names: Vec<_> = definition.services.keys().cloned().collect();
    assert_eq!(names, ["web", "db"]);
    assert_eq!(definition.services["db"].prune, Some(false));
    assert_eq!(definition.services["db"].app.env["MODE"], "1");
    let again = super::plan(&plan.yaml, &next).unwrap();
    assert_eq!(
        again.yaml, plan.yaml,
        "the next same release changes nothing"
    );
    assert!(again.removed.is_empty());
}
