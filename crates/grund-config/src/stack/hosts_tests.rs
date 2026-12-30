use crate::stack::parse;

use super::is_hostname;

fn with_hosts(web: &str, api: &str) -> String {
    format!(
        "stack:\n  name: shop\n  public:\n    - {{service: web, port: http, hosts: {web}}}\n    - {{service: api, port: http, hosts: {api}}}\n  services:\n    web:\n      image: nginx\n      ports: [{{name: http, port: 80, protocol: http}}]\n    api:\n      image: nginx\n      ports: [{{name: http, port: 80, protocol: http}}]\n"
    )
}

#[test]
fn hostnames_are_lowercase_fully_qualified_names() {
    for good in [
        "keystone.dev.kjuulh.io",
        "kjuulh.io",
        "a-1.xn--p1ai",
        "x.co",
    ] {
        assert!(is_hostname(good), "{good}");
    }
    let long = format!("{}.io", vec!["a".repeat(63); 4].join("."));
    for bad in [
        "Keystone.kjuulh.io",
        "localhost",
        "*.kjuulh.io",
        "kjuulh.io.",
        "-a.kjuulh.io",
        "a..io",
        "a.b1",
        "https://a.io",
        long.as_str(),
    ] {
        assert!(!is_hostname(bad), "{bad}");
    }
}

#[test]
fn declared_hosts_survive_parsing_and_omitted_hosts_keep_the_serialized_bytes() {
    let definition = parse(&with_hosts("[shop.example.com]", "[api.example.com]")).unwrap();
    assert_eq!(definition.public[0].hosts, ["shop.example.com"]);
    let legacy = parse(&with_hosts("[]", "[]")).unwrap();
    let json = serde_json::to_string(&legacy.public).unwrap();
    assert!(!json.contains("hosts"), "{json}");
}

#[test]
fn hosts_are_bounded_unique_in_the_stack_and_well_formed() {
    let eleven: Vec<String> = (0..11).map(|n| format!("h{n}.example.com")).collect();
    let cases = [
        (
            format!("[{}]", eleven.join(", ")),
            "[]",
            "stack.public[0].hosts",
        ),
        (
            "[a.example.com]".into(),
            "[a.example.com]",
            "stack.public[1].hosts",
        ),
        (
            "[a.example.com, a.example.com]".into(),
            "[]",
            "stack.public[0].hosts",
        ),
        ("[A.example.com]".into(), "[]", "stack.public[0].hosts"),
    ];
    for (web, api, field) in cases {
        let error = parse(&with_hosts(&web, api)).unwrap_err();
        assert_eq!(error.field, field, "{web} {api}");
    }
    let ten: Vec<String> = (0..10).map(|n| format!("h{n}.example.com")).collect();
    assert!(parse(&with_hosts(&format!("[{}]", ten.join(", ")), "[]")).is_ok());
}
