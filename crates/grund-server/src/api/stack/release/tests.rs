use super::agree;

#[test]
fn the_organisation_comes_from_the_token_unless_the_artifact_names_another() {
    assert_eq!(agree("", "", Some("kjuulh-dev")).unwrap(), "kjuulh-dev");
    assert_eq!(
        agree("", "kjuulh-dev", Some("kjuulh-dev")).unwrap(),
        "kjuulh-dev"
    );
    assert_eq!(agree("kjuulh-dev", "", None).unwrap(), "kjuulh-dev");
    let refused = agree("", "kjuulh-prod", Some("kjuulh-dev")).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("names organisation kjuulh-prod"),
        "{refused}"
    );
    assert!(agree("kjuulh-dev", "kjuulh-prod", None).is_err());
    assert!(agree("", "", None).is_err());
}
