use super::*;

#[test]
fn default_names_join_their_parts_and_long_ones_stay_unique_labels() {
    assert_eq!(default_name(&["shop", "db", "data"]), "shop-db-data");
    let long = "a".repeat(32);
    let one = default_name(&[&long, &long, "data"]);
    let two = default_name(&[&long, &long, "logs"]);
    assert_eq!(one.len(), 63);
    assert_ne!(one, two);
    assert!(valid_name(&one) && valid_name(&two));
    assert_eq!(one, default_name(&[&long, &long, "data"]));
}
