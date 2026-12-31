use clap::Parser;

use super::*;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    guard: SignupGuardArgs,
}

fn config(args: &[&str]) -> SignupGuardArgs {
    let mut argv = vec!["grund"];
    argv.extend_from_slice(args);
    Cli::parse_from(argv).guard
}

#[test]
fn a_bundled_disposable_domain_and_its_subdomains_are_refused() {
    let config = config(&[]);
    assert!(blocks(&config, "mailinator.com"));
    assert!(blocks(&config, "inbox.Mailinator.com."));
    assert!(!blocks(&config, "gmail.com"));
    assert!(!blocks(&config, "accept.test"));
}

#[test]
fn the_bundled_list_can_be_turned_off() {
    let config = config(&["--block-disposable-email", "false"]);
    assert!(!blocks(&config, "mailinator.com"));
}

#[test]
fn the_operators_file_adds_domains() {
    let mut config = config(&[]);
    config.blocked_email_domains = parse("# spam\nExample.org # mine\n\n")
        .map(str::to_ascii_lowercase)
        .collect();
    assert!(blocks(&config, "example.org"));
    assert!(blocks(&config, "mx.example.org"));
    assert!(!blocks(&config, "example.com"));
}

#[test]
fn the_domain_is_after_the_last_at() {
    assert_eq!(domain_of("a@b@c.example"), "c.example");
    assert_eq!(domain_of("nobody"), "");
}
