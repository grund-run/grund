use uuid::Uuid;

use super::{Claim, Coverage, decide, most_specific};
use crate::custom_domain::DomainName;

const DEV: Uuid = Uuid::from_u128(1);
const PROD: Uuid = Uuid::from_u128(2);

fn claim(organisation_id: Uuid, name: &str) -> Claim {
    Claim {
        organisation_id,
        name: name.into(),
    }
}

fn host(name: &str) -> DomainName {
    DomainName::parse(name).unwrap()
}

fn claims() -> Vec<Claim> {
    vec![
        claim(PROD, "kjuulh.io"),
        claim(DEV, "dev.kjuulh.io"),
        claim(PROD, "prod.kjuulh.io"),
    ]
}

fn owned(domain: &str) -> Coverage {
    Coverage::Owned {
        domain: domain.into(),
    }
}

#[test]
fn a_verified_host_or_parent_covers_the_host() {
    let claims = claims();
    assert_eq!(
        decide(&host("kjuulh.io"), PROD, &claims),
        owned("kjuulh.io")
    );
    assert_eq!(
        decide(&host("keystone.kjuulh.io"), PROD, &claims),
        owned("kjuulh.io")
    );
    assert_eq!(
        decide(&host("a.b.prod.kjuulh.io"), PROD, &claims),
        owned("prod.kjuulh.io")
    );
}

#[test]
fn the_most_specific_verified_domain_decides_the_organisation() {
    let claims = claims();
    assert_eq!(
        decide(&host("keystone.dev.kjuulh.io"), DEV, &claims),
        owned("dev.kjuulh.io")
    );
    assert_eq!(
        decide(&host("keystone.dev.kjuulh.io"), PROD, &claims),
        Coverage::Foreign {
            domain: "dev.kjuulh.io".into()
        }
    );
    assert_eq!(
        decide(&host("keystone.kjuulh.io"), DEV, &claims),
        Coverage::Foreign {
            domain: "kjuulh.io".into()
        }
    );
    assert_eq!(
        decide(&host("dev.kjuulh.io"), DEV, &claims),
        owned("dev.kjuulh.io")
    );
}

#[test]
fn unrelated_or_lookalike_names_do_not_cover_a_host() {
    let claims = claims();
    for name in [
        "kjuulh.com",
        "notkjuulh.io",
        "evil-dev.kjuulh.io.example.com",
    ] {
        assert_eq!(
            decide(&host(name), PROD, &claims),
            Coverage::Unverified,
            "{name}"
        );
    }
    assert_eq!(
        most_specific(&host("xdev.kjuulh.io"), &claims).map(|c| c.name.as_str()),
        Some("kjuulh.io")
    );
    assert_eq!(
        decide(&host("a.example.com"), PROD, &[]),
        Coverage::Unverified
    );
}
