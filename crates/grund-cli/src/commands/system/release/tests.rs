use std::io::Write;

use sha2::{Digest, Sha256};

use super::{
    manifest::{Advertisement, select},
    verify::publish_verified,
    *,
};

#[test]
fn checksum_failure_leaves_the_previous_executable_untouched() {
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("grund");
    std::fs::write(&destination, b"previous executable").unwrap();
    let mut staged = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    staged.write_all(b"corrupt candidate").unwrap();
    let mut hash = Sha256::new();
    hash.update(b"corrupt candidate");
    assert!(publish_verified(staged, &destination, &"0".repeat(64), 17, hash).is_err());
    assert_eq!(std::fs::read(destination).unwrap(), b"previous executable");
}

#[test]
fn alpha_numbers_order_numerically_and_stable_wins_its_base() {
    assert!(Version::parse("v1.2.3-alpha.10").unwrap() > Version::parse("v1.2.3-alpha.9").unwrap());
    assert!(Version::parse("v1.2.3").unwrap() > Version::parse("v1.2.3-alpha.100").unwrap());
    for invalid in [
        "1.2.3",
        "v01.2.3",
        "v1.2.3-beta.1",
        "v1.2.3-alpha.0",
        "v1.2.3-alpha.01",
        "v1.2.3+dev",
        "v1.2.3/evil",
    ] {
        assert!(Version::parse(invalid).is_err());
    }
}

#[test]
fn stable_selection_excludes_alphas_and_all_selection_excludes_drafts() {
    let releases = || {
        vec![
            Advertisement {
                tag_name: "v2.0.0-alpha.10".into(),
                draft: false,
            },
            Advertisement {
                tag_name: "v1.0.0".into(),
                draft: false,
            },
            Advertisement {
                tag_name: "v9.0.0".into(),
                draft: true,
            },
        ]
    };
    assert_eq!(
        select(releases(), Channel::Stable).as_deref(),
        Some("v1.0.0")
    );
    assert_eq!(
        select(releases(), Channel::Alpha).as_deref(),
        Some("v2.0.0-alpha.10")
    );
}

#[test]
fn checksum_duplicates_and_unsafe_names_are_refused() {
    let hash = "a".repeat(64);
    assert!(
        checksums(&format!(
            "{hash}  grund-linux-amd64\n{hash}  grund-linux-amd64\n"
        ))
        .is_err()
    );
    assert!(checksums(&format!("{hash}  ../grund\n")).is_err());
    assert!(checksums(&format!("{}  grund\n", hash.to_uppercase())).is_err());
    assert_eq!(checksums(&format!("{hash}  grund\n")).unwrap().len(), 1);
}
