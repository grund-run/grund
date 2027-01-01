use grund_domain::volume::Reclaim;
use uuid::Uuid;

use super::{CreateForm, manages, new_volume, outcome};
use crate::services::volumes::VolumesError;

fn form(machine: &str, reclaim: &str, backup: Option<&str>) -> CreateForm {
    CreateForm {
        csrf: String::new(),
        key: String::new(),
        name: " shop-data ".into(),
        machine: machine.into(),
        reclaim: reclaim.into(),
        backup: backup.map(str::to_owned),
    }
}

#[test]
fn the_form_names_a_machine_and_keeps_the_volume_unless_asked_to_delete_it() {
    let machine = Uuid::from_u128(7);
    let kept = new_volume(&form(&machine.to_string(), "", None)).expect("valid form");
    assert_eq!(kept.name, "shop-data");
    assert_eq!(
        (kept.machine, kept.reclaim, kept.backup),
        (machine, Reclaim::Retain, false)
    );
    let deleted = new_volume(&form(&machine.to_string(), "delete", Some("on"))).unwrap();
    assert_eq!((deleted.reclaim, deleted.backup), (Reclaim::Delete, true));
    assert!(new_volume(&form("box", "", None)).is_none());
    assert!(new_volume(&form(&machine.to_string(), "keep", None)).is_none());
}

#[test]
fn only_owners_and_admins_create_and_each_refusal_has_its_own_code() {
    assert!(manages("owner") && manages("admin") && !manages("member"));
    assert_eq!(outcome(Ok(())).ok().unwrap(), "done=created");
    let refused = |error| outcome::<()>(Err(error)).ok().unwrap();
    assert_eq!(refused(VolumesError::InvalidMachine), "error=machine");
    assert_eq!(refused(VolumesError::Invalid("taken".into())), "error=name");
    assert_eq!(refused(VolumesError::Conflict), "error=resubmitted");
}
