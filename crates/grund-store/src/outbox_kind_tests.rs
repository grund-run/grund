use super::{Kind, NAMES};

#[test]
fn every_kind_reads_back_from_its_name() {
    for (kind, name) in NAMES {
        assert_eq!(kind.as_str(), name);
        assert_eq!(Kind::parse(name), Some(kind));
    }
    assert_eq!(
        Kind::parse("account.confirmed"),
        Some(Kind::AccountConfirmed)
    );
    assert_eq!(Kind::parse("mail.unknown"), None);
}
