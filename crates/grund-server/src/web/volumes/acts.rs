use grund_domain::volume::Reclaim;

use crate::services::volumes::resources::Change;

pub struct Act {
    pub change: &'static str,
    pub label: &'static str,
    pub kind: &'static str,
}

const FREE: Act = Act {
    change: "free",
    label: "Free",
    kind: "secondary",
};
const DELETE: Act = Act {
    change: "delete",
    label: "Delete",
    kind: "danger",
};
const UNDELETE: Act = Act {
    change: "restore",
    label: "Undelete",
    kind: "secondary",
};
const RETAIN: Act = Act {
    change: "retain",
    label: "Keep when released",
    kind: "secondary",
};
const RECLAIM_DELETE: Act = Act {
    change: "reclaim-delete",
    label: "Delete when released",
    kind: "secondary",
};

pub(super) fn actions(lifecycle: &str, reclaim: &str, role: &str) -> Vec<Act> {
    if lifecycle == "deleting" {
        return if role == "owner" {
            vec![UNDELETE]
        } else {
            Vec::new()
        };
    }
    if !matches!(role, "owner" | "admin") {
        return Vec::new();
    }
    let mut acts = vec![if reclaim == "retain" {
        RECLAIM_DELETE
    } else {
        RETAIN
    }];
    if lifecycle == "released" {
        acts.push(FREE);
    }
    if lifecycle != "attached" {
        acts.push(DELETE);
    }
    acts
}

pub fn change(change: &str) -> Option<Change> {
    Some(match change {
        "free" => Change::Free,
        "retain" => Change::Reclaim(Reclaim::Retain),
        "reclaim-delete" => Change::Reclaim(Reclaim::Delete),
        "delete" => Change::Delete,
        "restore" => Change::Restore,
        _ => return None,
    })
}

pub fn allowed(change: Change, role: &str) -> bool {
    match change {
        Change::Restore => role == "owner",
        _ => matches!(role, "owner" | "admin"),
    }
}

pub(super) fn refusal(code: &str) -> &'static str {
    match code {
        "gone" => "That volume no longer exists.",
        "changed" => "The volume changed since the page loaded. Review it and try again.",
        "claimed" => {
            "An attached volume is neither freed nor deleted. Remove it from its declaration first."
        }
        "not-allowed" => "Your role does not allow that.",
        "machine" => "Choose one of your own machines that can hold volumes.",
        "name" => "Name the volume with a lowercase DNS label no other volume has.",
        "resubmitted" => {
            "That form was already used for another volume. Reload the page and try again."
        }
        "refused" => "The volume's state no longer allows that change.",
        _ => "",
    }
}
