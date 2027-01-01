use super::super::super::VolumeCommand;
use super::*;
use mire::Command;

#[test]
fn a_deleting_or_lost_volume_is_never_claimed_or_given_a_policy() {
    let mut deleting = requested();
    decide(
        &mut deleting,
        VolumeCommand::Delete {
            at: at(),
            purge_after: at() + chrono::Duration::days(7),
        },
    )
    .unwrap();
    assert_eq!(deleting.lifecycle(), Lifecycle::Deleting);
    let claim = || VolumeCommand::Claim {
        claim: claim_of(5, "data"),
        at: at(),
    };
    assert!(matches!(
        claim().handle(&deleting),
        Err(VolumeError::Deleting)
    ));
    let reclaim = VolumeCommand::SetReclaim {
        reclaim: Reclaim::Delete,
        at: at(),
    };
    assert!(matches!(
        reclaim.handle(&deleting),
        Err(VolumeError::Deleting)
    ));
    let mut lost = requested();
    lost.lost_host_id = Some(Uuid::from_u128(4));
    assert!(matches!(claim().handle(&lost), Err(VolumeError::Lost)));
}

#[test]
fn reclaim_changes_only_when_it_differs() {
    let mut volume = requested();
    let set = |reclaim| VolumeCommand::SetReclaim { reclaim, at: at() };
    assert_eq!(decide(&mut volume, set(Reclaim::Retain)).unwrap(), 0);
    assert_eq!(decide(&mut volume, set(Reclaim::Delete)).unwrap(), 1);
    assert_eq!(volume.reclaim, Reclaim::Delete);
}

#[test]
fn a_hosted_block_is_claimed_only_by_its_custody_app_for_now() {
    let mut volume = requested();
    volume.size_gib = Some(1);
    volume.custody_app_id = Some(Uuid::from_u128(2));
    decide(
        &mut volume,
        VolumeCommand::Unclaim {
            reason: Unclaim::ServiceRemoved,
            at: at(),
        },
    )
    .unwrap();
    let claim = |app| VolumeCommand::Claim {
        claim: claim_of(app, "data"),
        at: at(),
    };
    assert!(matches!(
        claim(5).handle(&volume),
        Err(VolumeError::HostedCustody)
    ));
    assert_eq!(decide(&mut volume, claim(2)).unwrap(), 1);
}
