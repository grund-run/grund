use grund_domain::volume::Reclaim;

use super::reclaim;

#[test]
fn a_created_volume_retains_unless_asked_to_delete() {
    assert_eq!(reclaim("").unwrap(), Reclaim::Retain);
    assert_eq!(reclaim("retain").unwrap(), Reclaim::Retain);
    assert_eq!(reclaim("delete").unwrap(), Reclaim::Delete);
    assert!(reclaim("keep").is_err());
}
