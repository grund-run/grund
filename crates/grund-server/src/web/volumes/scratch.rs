use grund_store::volume_copies::Copy;

use super::VolumeItem;

pub fn annotate(items: &mut [VolumeItem], copies: &[Copy]) {
    for item in items {
        if let Some(copy) = copies.iter().find(|copy| copy.copy_name == item.name) {
            item.detail = format!("{} · {}", item.detail, lease(copy));
        }
    }
}

fn lease(copy: &Copy) -> String {
    format!(
        "scratch copy of {} for stack {}, removed at {}",
        copy.source_name,
        copy.stack_name,
        copy.expires_at.format("%-d %b %Y %H:%M UTC")
    )
}

#[cfg(test)]
mod tests;
