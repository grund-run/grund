use super::*;

const FILE: &str = "stack:\n  name: shop\n  services:\n    web:\n      image: nginx\n";

fn revision(yaml: &str) -> Revision {
    Revision {
        number: 3,
        yaml: yaml.into(),
        services: BTreeMap::new(),
        public_service: None,
        public_port: None,
        created_at: Utc::now(),
        created_by: Uuid::nil(),
        rollback_of: None,
    }
}

fn row() -> store::Row {
    let stack = Stack {
        exists: true,
        name: "shop".into(),
        revisions: BTreeMap::from([(3, revision(FILE))]),
        desired_revision: 3,
        applied_revision: 3,
        status: Status::Ready,
        ..Default::default()
    };
    store::Row {
        stack_id: Uuid::now_v7(),
        state: Json(stack),
        stream_version: 41,
    }
}

fn proposal<'a>(
    definition: &'a Definition,
    proposed: &'a Revision,
    row: &'a store::Row,
) -> Proposal<'a> {
    Proposal {
        definition,
        revision: proposed,
        changed: &[],
        before: Some(row),
        expected: Some(41),
        directed: false,
    }
}

fn matches(
    change: impl FnOnce(&mut store::Row),
    file: &str,
    tune: impl FnOnce(&mut Proposal),
) -> bool {
    let definition = stack::parse(file).unwrap();
    let proposed = revision(file);
    let mut row = row();
    change(&mut row);
    let mut asked = proposal(&definition, &proposed, &row);
    tune(&mut asked);
    asked.matching().is_some()
}

#[test]
fn the_desired_file_of_a_settled_stack_at_the_expected_version_is_unchanged() {
    assert!(matches(|_| {}, FILE, |_| {}));
    let reformatted =
        "# the same stack\nstack:\n  name: shop\n  services:\n    web: {image: nginx}\n";
    assert!(
        matches(|_| {}, reformatted, |_| {}),
        "normalised, not byte-equal"
    );
}

#[test]
fn a_real_change_or_a_directed_deploy_is_not_unchanged() {
    let other = "stack:\n  name: shop\n  services:\n    web:\n      image: nginx:2\n";
    assert!(!matches(|_| {}, other, |_| {}));
    let changed: &'static [String] = Box::leak(Box::new(["web".to_string()]));
    assert!(!matches(|_| {}, FILE, |p| p.changed = changed));
    assert!(!matches(|_| {}, FILE, |p| p.directed = true));
    assert!(!matches(|_| {}, FILE, |p| p.expected = Some(40)));
    assert!(!matches(|_| {}, FILE, |p| p.expected = None));
    assert!(!matches(|_| {}, FILE, |p| p.before = None));
}

#[test]
fn a_stack_not_ready_or_mid_operation_takes_the_normal_path() {
    for status in [
        Status::Waiting,
        Status::Deploying,
        Status::Degraded,
        Status::Halted,
    ] {
        assert!(
            !matches(|r| r.state.0.status = status, FILE, |_| {}),
            "{status:?}"
        );
    }
    let open = operation(Kind::Deploy, 3, 2, vec!["web".into()], Utc::now());
    assert!(!matches(|r| r.state.0.operation = Some(open), FILE, |_| {}));
    assert!(!matches(|r| r.state.0.applied_revision = 2, FILE, |_| {}));
    let deleted = |r: &mut store::Row| {
        r.state.0.status = Status::Deleted;
        r.state.0.purge_after = Some(Utc::now());
    };
    assert!(!matches(deleted, FILE, |_| {}));
}
