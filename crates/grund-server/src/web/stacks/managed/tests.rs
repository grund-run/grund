use std::collections::BTreeMap;

use grund_store::stack_owners::Owner;
use uuid::Uuid;

use crate::web::stacks::{DeployForm, DeployPage};

fn keystone() -> Owner {
    Owner {
        stack_id: Uuid::nil(),
        forest_organisation: "kjuulh".into(),
        project: "keystone".into(),
        destination: "grund-kjuulh-dev".into(),
        release_name: "r-17".into(),
        commit_sha: "abc123".into(),
        adopted: false,
        prune: true,
    }
}

fn editor(managed: Option<&Owner>) -> String {
    let form = DeployForm {
        stack: "keystone".into(),
        file: "stack:\n  name: keystone\n".into(),
        ..Default::default()
    };
    crate::templates::compiled::pages::stack_deploy::render(&DeployPage {
        slug: "kjuulh-dev",
        manages: true,
        csrf: "csrf",
        form: &form,
        preview: None,
        errors: &BTreeMap::new(),
        starters: &[],
        secret_names: Vec::new(),
        managed,
    })
}

#[test]
fn the_editor_of_a_managed_stack_warns_that_the_next_deploy_overwrites_edits() {
    let html = editor(Some(&keystone()));
    assert!(html.contains("Managed declaratively"), "{html}");
    assert!(html.contains("overwritten by the next deploy"), "{html}");
    assert!(html.contains("kjuulh/keystone"), "{html}");
    let plain = editor(None);
    assert!(!plain.contains("Managed declaratively"));
}

#[test]
fn managed_stacks_are_tagged_in_the_list() {
    let mut owners = std::collections::HashMap::new();
    owners.insert(Uuid::nil(), keystone());
    assert_eq!(super::tags(&owners, Uuid::nil()), ["Managed declaratively"]);
    assert!(super::tags(&owners, Uuid::max()).is_empty());
}
