use crate::*;
use clap::Parser;

#[test]
fn standalone_targets_are_global_across_the_client_command_tree() {
    for args in [
        [
            "grund",
            "--instance",
            "https://flag.invalid",
            "--org",
            "flag-org",
            "app",
            "list",
        ],
        [
            "grund",
            "app",
            "--instance",
            "https://flag.invalid",
            "--org",
            "flag-org",
            "list",
        ],
        [
            "grund",
            "app",
            "list",
            "--instance",
            "https://flag.invalid",
            "--org",
            "flag-org",
        ],
    ] {
        let parsed = Standalone::try_parse_from(args).unwrap();
        let target = parsed.command.global();
        assert_eq!(target.instance.as_deref(), Some("https://flag.invalid"));
        assert_eq!(target.org.as_deref(), Some("flag-org"));
    }
}
