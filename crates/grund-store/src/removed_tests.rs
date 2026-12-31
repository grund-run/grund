#[test]
fn the_placeholder_is_a_valid_name() {
    let name = super::placeholder(uuid::Uuid::now_v7());
    assert_eq!(name.len(), 32);
    assert!(grund_config::names::Username::parse(&name).is_ok());
}
