use super::*;
use crate::output::Format;

#[test]
fn completed_restore_guidance_selects_a_volume_named_null_instead_of_the_default() {
    let output = volume_status_output(json!({
        "name": "null",
        "restoreStatus": "completed",
        "status": "available",
    }));
    let text = output.render(Format::Text);
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("data_volume:"))
        .expect("completed restore has a selection line")
        .trim();
    let yaml = format!(
        "stack:\n  name: recovery\n  services:\n    storage:\n      template: seaweedfs\n      {line}\n"
    );
    let definition = grund_config::stack::parse(&yaml).expect("selection is valid stack YAML");
    assert_eq!(
        definition.services["storage"].data_volume.as_deref(),
        Some("null")
    );
}

#[test]
fn only_completed_live_restores_offer_cutover_without_changing_machine_output() {
    for restore in ["", "pending", "leased", "failed", "completed"] {
        for status in [
            "requested",
            "available",
            "attached",
            "lost",
            "pending_deletion",
            "deleted",
        ] {
            let volume = json!({
                "name": "actual-recovered-volume",
                "restoreStatus": restore,
                "status": status,
            });
            let baseline = Output::fields(volume.clone());
            let output = volume_status_output(volume);
            let text = output.render(Format::Text);
            assert_eq!(
                text.contains("data_volume: actual-recovered-volume"),
                restore == "completed" && matches!(status, "available" | "attached"),
            );
            for format in [Format::Json, Format::Yaml] {
                assert_eq!(output.render(format), baseline.render(format));
            }
        }
    }
}
