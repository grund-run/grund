use clap::Parser;

use super::{SignupArgs, SignupMode};

#[derive(Parser)]
struct Harness {
    #[command(flatten)]
    signup: SignupArgs,
}

fn parse(args: &[&str]) -> SignupArgs {
    Harness::try_parse_from(std::iter::once("grund").chain(args.iter().copied()))
        .unwrap()
        .signup
}

#[test]
fn sign_up_is_open_unless_told_otherwise() {
    assert_eq!(parse(&[]).mode(), SignupMode::Open);
    assert_eq!(
        parse(&["--signup-enabled", "true"]).mode(),
        SignupMode::Open
    );
}

#[test]
fn the_old_switch_off_is_closed() {
    let args = parse(&["--signup-enabled", "false"]);
    assert_eq!(args.mode(), SignupMode::Closed);
    assert!(args.validate().is_ok());
}

#[test]
fn the_mode_wins_when_both_agree() {
    let args = parse(&["--signup-mode", "approval", "--signup-enabled", "true"]);
    assert_eq!(args.mode(), SignupMode::Approval);
    assert!(args.validate().is_ok());
    let closed = parse(&["--signup-mode", "closed", "--signup-enabled", "false"]);
    assert!(closed.validate().is_ok());
}

#[test]
fn a_contradiction_stops_the_start() {
    for args in [
        &["--signup-mode", "approval", "--signup-enabled", "false"][..],
        &["--signup-mode", "open", "--signup-enabled", "false"][..],
        &["--signup-mode", "closed", "--signup-enabled", "true"][..],
    ] {
        let error = parse(args).validate().unwrap_err().to_string();
        assert!(error.contains("remove GRUND_SIGNUP_ENABLED"), "{error}");
    }
}

#[test]
fn an_unknown_mode_is_refused() {
    let parsed = Harness::try_parse_from(["grund", "--signup-mode", "invite"]);
    assert!(parsed.is_err());
}
