use serde_json::json;

use super::*;

fn args(forest_org: Option<&str>, provider_url: Option<&str>) -> ConnectArgs {
    ConnectArgs {
        env: "dev".into(),
        name: None,
        forest_org: forest_org.map(str::to_string),
        provider_url: provider_url.map(str::to_string),
        days: "365".into(),
        dry_run: false,
    }
}

fn connection() -> Value {
    json!({
        "organisation": "kjuulh-dev",
        "environment": "dev",
        "name": "grund-kjuulh-dev",
        "instanceUrl": "https://grund.example.com",
        "grundToken": "grund_pat_abc123",
    })
}

#[test]
fn the_command_names_a_generic_destination_with_the_token_sensitive() {
    let text = command(
        &args(Some("kjuulh"), Some("http://provider:4060")),
        &connection(),
    );
    assert_eq!(
        text,
        "forest destination create \\\n  --organisation kjuulh \\\n  --name grund-kjuulh-dev \\\n  \
         --environment dev \\\n  --type forest/generic@1 \\\n  \
         --metadata provider_url=http://provider:4060 \\\n  \
         --metadata instance_url=https://grund.example.com \\\n  \
         --metadata grund_org=kjuulh-dev \\\n  --metadata grund_token=grund_pat_abc123 \\\n  \
         --sensitive grund_token\n"
    );
    assert_eq!(text.matches("grund_pat_abc123").count(), 1);
}

#[test]
fn unknown_forest_settings_are_left_to_the_shell() {
    let text = command(&args(None, None), &connection());
    assert!(text.contains("--organisation \"$FOREST_ORG\" \\"), "{text}");
    assert!(
        text.contains("--metadata \"provider_url=$GRUND_PROVIDER_URL\" \\"),
        "{text}"
    );
}

#[test]
fn a_value_the_shell_would_split_or_expand_is_single_quoted() {
    assert_eq!(quote("grund-acme"), "grund-acme");
    assert_eq!(quote("my env"), "'my env'");
    assert_eq!(quote("$HOME"), "'$HOME'");
    assert_eq!(quote("it's"), "'it'\\''s'");
    assert_eq!(quote(""), "''");
}
