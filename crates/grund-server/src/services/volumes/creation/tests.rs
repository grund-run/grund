use grund_domain::volume::{Reclaim, Unclaim, VolumeCommand};
use uuid::Uuid;

use super::{NewVolume, checked, commands};
use crate::services::volumes::VolumesError;

fn new(name: &str) -> NewVolume {
    NewVolume {
        name: name.into(),
        machine: Uuid::from_u128(3),
        source: None,
        backup: true,
        reclaim: Reclaim::Retain,
    }
}

#[test]
fn a_volume_needs_a_dns_label_name_and_a_canonical_host_source() {
    assert_eq!(checked(&new("shop-data")).unwrap(), None);
    for bad in ["", "Shop", "-shop", &"a".repeat(64)] {
        assert!(
            matches!(checked(&new(bad)), Err(VolumesError::Invalid(_))),
            "{bad}"
        );
    }
    let sourced = NewVolume {
        source: Some("/srv/shop".into()),
        ..new("shop-data")
    };
    assert_eq!(checked(&sourced).unwrap().as_deref(), Some("/srv/shop"));
    let unsafe_source = NewVolume {
        source: Some("/srv/../etc".into()),
        ..new("shop-data")
    };
    assert!(matches!(
        checked(&unsafe_source),
        Err(VolumesError::Invalid(_))
    ));
}

#[test]
fn a_created_volume_is_its_own_custody_named_placed_and_left_unclaimed() {
    let (org, id, machine) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let made = commands((org, id, machine), &new("shop-data"), None);
    match &made[..] {
        [
            VolumeCommand::Request {
                app_id,
                name,
                backup: true,
                size_gib: None,
                ..
            },
            VolumeCommand::Name { name: named, .. },
            VolumeCommand::Place { machine_id, .. },
            VolumeCommand::Unclaim {
                reason: Unclaim::Detached,
                ..
            },
            VolumeCommand::Free { .. },
        ] => {
            assert_eq!(*app_id, id, "no app holds it: it is its own custody");
            assert_eq!((name.as_str(), named.as_str()), ("shop-data", "shop-data"));
            assert_eq!(*machine_id, machine);
        }
        other => panic!("{other:?}"),
    }
    let deleting = NewVolume {
        reclaim: Reclaim::Delete,
        ..new("scratch")
    };
    let made = commands((org, id, machine), &deleting, None);
    assert!(matches!(
        made.last(),
        Some(VolumeCommand::SetReclaim {
            reclaim: Reclaim::Delete,
            ..
        })
    ));
}
