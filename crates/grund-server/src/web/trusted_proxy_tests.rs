use axum::http::HeaderValue;

use super::*;

fn headers(forwarded: &[&str]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for value in forwarded {
        map.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
    }
    map
}

fn nets(list: &str) -> Vec<ProxyNet> {
    let mut args = TrustedProxyArgs {
        trusted_proxies: Some(list.into()),
        nets: Vec::new(),
    };
    args.validate(0).unwrap();
    args.nets
}

#[test]
fn blocks_and_addresses_parse_and_contain() {
    let net: ProxyNet = "172.18.0.0/16".parse().unwrap();
    assert!(net.contains("172.18.4.2".parse().unwrap()));
    assert!(!net.contains("172.19.0.1".parse().unwrap()));
    assert!(net.contains("::ffff:172.18.0.9".parse().unwrap()));
    let single: ProxyNet = "fd00::1".parse().unwrap();
    assert!(single.contains("fd00::1".parse().unwrap()));
    assert!(!single.contains("fd00::2".parse().unwrap()));
    assert!(
        "0.0.0.0/0"
            .parse::<ProxyNet>()
            .unwrap()
            .contains("8.8.8.8".parse().unwrap())
    );
    assert!("10.0.0.0/33".parse::<ProxyNet>().is_err());
    assert!("traefik".parse::<ProxyNet>().is_err());
}

#[test]
fn a_header_from_an_untrusted_peer_is_ignored() {
    let h = headers(&["6.6.6.6"]);
    assert_eq!(
        resolve(&h, Some("203.0.113.9"), &nets("172.18.0.2")),
        "203.0.113.9"
    );
}

#[test]
fn the_right_most_untrusted_entry_is_the_client() {
    let nets = nets("172.18.0.0/16, 192.168.1.1");
    let h = headers(&["6.6.6.6, 198.51.100.7", "192.168.1.1"]);
    assert_eq!(resolve(&h, Some("172.18.0.2"), &nets), "198.51.100.7");
}

#[test]
fn a_trusted_peer_without_a_header_is_the_client() {
    let h = headers(&[]);
    assert_eq!(
        resolve(&h, Some("172.18.0.2"), &nets("172.18.0.2")),
        "172.18.0.2"
    );
}

#[test]
fn proxies_and_a_hop_count_cannot_be_combined() {
    let mut args = TrustedProxyArgs {
        trusted_proxies: Some("10.0.0.1".into()),
        nets: Vec::new(),
    };
    assert!(args.validate(1).is_err());
    let mut empty = TrustedProxyArgs {
        trusted_proxies: Some(" ".into()),
        nets: Vec::new(),
    };
    assert!(empty.validate(1).is_ok());
    assert!(empty.nets.is_empty());
}

#[test]
fn without_trusted_proxies_the_forwarded_header_is_ignored() {
    let h = headers(&["6.6.6.6"]);
    assert_eq!(client_address(&h, Some("10.0.0.1"), 0, &[]), "10.0.0.1");
}

#[test]
fn with_one_proxy_the_entry_it_appended_is_the_client_and_spoofed_ones_are_ignored() {
    let h = headers(&["6.6.6.6, 203.0.113.9"]);
    assert_eq!(by_hops(&h, Some("10.0.0.1"), 1), "203.0.113.9");
    assert_eq!(by_hops(&h, Some("10.0.0.1"), 2), "6.6.6.6");
    assert_eq!(by_hops(&h, Some("10.0.0.1"), 3), "10.0.0.1");
}
