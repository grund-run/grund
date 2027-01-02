use serde_json::{Value, json};

use super::*;
use crate::error::CliResult;

pub(super) fn edit_settings(settings: &mut Value, item: &SetItem) -> CliResult<()> {
    match item {
        SetItem::Placement {
            labels,
            kind,
            spread_by,
            near,
            apart,
            machines,
            clear,
        } => {
            if *clear {
                if let Some(object) = settings.as_object_mut() {
                    object.remove("placement");
                    object.remove("machines");
                }
                return Ok(());
            }
            if !settings["placement"].is_object() {
                settings["placement"] = json!({});
            }
            let placement = &mut settings["placement"];
            if !labels.is_empty() {
                let mut map = serde_json::Map::new();
                for pair in labels {
                    let (k, v) = split_pair(pair, "label")?;
                    map.insert(k.to_string(), json!(v));
                }
                placement["labels"] = Value::Object(map);
            }
            if let Some(kind) = kind {
                placement["kind"] = json!(match kind.as_str() {
                    "own" => "MACHINE_KIND_OWN",
                    "hosted" => "MACHINE_KIND_HOSTED",
                    _ => "MACHINE_KIND_UNSPECIFIED",
                });
            }
            if let Some(key) = spread_by {
                placement["spreadBy"] = json!(key);
            }
            if !near.is_empty() {
                placement["near"] = json!(near);
            }
            if !apart.is_empty() {
                placement["apart"] = json!(apart);
            }
            if !machines.is_empty() {
                settings["machines"] = json!(machines);
            }
        }
        SetItem::AutoRollback { value } => settings["autoRollback"] = json!(value == "on"),
        _ => {}
    }
    Ok(())
}
