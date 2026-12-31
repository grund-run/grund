use super::*;
use mire::{Aggregate, Command};

#[test]
fn deletion_waits_until_due_and_restoration_recovers_same_volume() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let deadline = at + chrono::Duration::days(7);
    let mut volume = Volume::default();
    for event in (VolumeCommand::Request {
        organisation_id: Uuid::nil(),
        app_id: Uuid::nil(),
        name: "data".into(),
        path: "/data".into(),
        source: None,
        backup: true,
        size_gib: None,
        at,
    })
    .handle(&volume)
    .unwrap()
    {
        volume.apply(&event);
    }
    volume.apply(&VolumeEvent::Placed {
        machine_id: Uuid::nil(),
        placed_at: at,
    });
    for event in (VolumeCommand::Delete {
        at,
        purge_after: deadline,
    })
    .handle(&volume)
    .unwrap()
    {
        volume.apply(&event);
    }
    assert_eq!(volume.status, Some(VolumeStatus::PendingDeletion));
    assert_eq!(
        VolumeCommand::Purge {
            at: deadline - chrono::Duration::seconds(1)
        }
        .handle(&volume)
        .unwrap_err()
        .to_string(),
        VolumeError::InvalidAcknowledgement.to_string()
    );
    assert!(
        VolumeCommand::Attach {
            machine_id: Uuid::nil(),
            path: "/data".into(),
            at
        }
        .handle(&volume)
        .is_err()
    );
    for event in (VolumeCommand::Restore {
        at: deadline - chrono::Duration::seconds(1),
    })
    .handle(&volume)
    .unwrap()
    {
        volume.apply(&event);
    }
    assert_eq!(volume.status, Some(VolumeStatus::Available));
    assert!(volume.backup);
    assert_eq!(volume.purge_after, None);
}

#[test]
fn deleting_an_app_extends_an_already_pending_volume_to_the_app_deadline() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let existing_deadline = at + chrono::Duration::days(1);
    let app_deadline = at + chrono::Duration::days(7);
    let mut volume = Volume {
        organisation_id: Some(Uuid::nil()),
        app_id: Some(Uuid::nil()),
        status: Some(VolumeStatus::PendingDeletion),
        purge_after: Some(existing_deadline),
        ..Volume::default()
    };
    for event in (VolumeCommand::Delete {
        at,
        purge_after: app_deadline,
    })
    .handle(&volume)
    .unwrap()
    {
        volume.apply(&event);
    }
    assert_eq!(volume.purge_after, Some(app_deadline));
    assert!(
        VolumeCommand::Purge {
            at: existing_deadline
        }
        .handle(&volume)
        .is_err()
    );
    assert!(
        VolumeCommand::Restore {
            at: app_deadline - chrono::Duration::seconds(1)
        }
        .handle(&volume)
        .is_ok()
    );
}

#[test]
fn purge_is_final_and_an_expired_volume_cannot_be_restored() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let mut volume = Volume {
        organisation_id: Some(Uuid::nil()),
        app_id: Some(Uuid::nil()),
        status: Some(VolumeStatus::PendingDeletion),
        purge_after: Some(at),
        ..Volume::default()
    };
    assert!(VolumeCommand::Restore { at }.handle(&volume).is_err());
    let events = VolumeCommand::Purge { at }.handle(&volume).unwrap();
    assert_eq!(
        events,
        vec![VolumeEvent::PurgeRequested {
            requested_at: at,
            actor: None,
            reason: None,
        }]
    );
    for event in events {
        volume.apply(&event);
    }
    assert_eq!(volume.status, Some(VolumeStatus::Deleting));
    for event in (VolumeCommand::FinalizeWithoutErasure { at })
        .handle(&volume)
        .unwrap()
    {
        volume.apply(&event);
    }
    assert_eq!(volume.status, Some(VolumeStatus::Deleted));
    assert!(VolumeCommand::Restore { at }.handle(&volume).is_err());
}
#[test]
fn explicit_purge_requires_pending_deletion_and_records_actor_reason_and_time() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let actor = Uuid::from_u128(42);
    let mut volume = Volume {
        status: Some(VolumeStatus::Available),
        ..Volume::default()
    };
    let command = || VolumeCommand::PurgeNow {
        actor,
        reason: "owned synthetic app cleanup".into(),
        at,
    };
    assert!(command().handle(&volume).is_err());
    volume.status = Some(VolumeStatus::PendingDeletion);
    volume.purge_after = Some(at + chrono::Duration::days(7));
    let events = command().handle(&volume).unwrap();
    assert_eq!(
        events,
        vec![VolumeEvent::PurgeRequested {
            requested_at: at,
            actor: Some(actor),
            reason: Some("owned synthetic app cleanup".into()),
        }]
    );
    volume.apply(&events[0]);
    assert_eq!(volume.status, Some(VolumeStatus::Deleting));
    assert_eq!(volume.purge_after, None);
    assert!(command().handle(&volume).is_err());

    let historic: VolumeEvent =
        serde_json::from_value(serde_json::json!({"type":"purge_requested","requested_at":at}))
            .unwrap();
    assert_eq!(
        historic,
        VolumeEvent::PurgeRequested {
            requested_at: at,
            actor: None,
            reason: None,
        }
    );
}

#[test]
fn hosted_volume_never_mounts_before_backend_receipt_or_deletes_before_detach() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let machine = Uuid::from_u128(1);
    let other = Uuid::from_u128(2);
    let mut volume = Volume::default();
    let decide = |volume: &mut Volume, command: VolumeCommand| {
        for event in command.handle(volume)? {
            volume.apply(&event);
        }
        Ok::<_, VolumeError>(())
    };
    decide(
        &mut volume,
        VolumeCommand::Request {
            organisation_id: Uuid::nil(),
            app_id: Uuid::nil(),
            name: "data".into(),
            path: "/data".into(),
            source: None,
            backup: true,
            size_gib: Some(16),
            at,
        },
    )
    .unwrap();
    decide(
        &mut volume,
        VolumeCommand::Place {
            machine_id: machine,
            at,
        },
    )
    .unwrap();
    decide(
        &mut volume,
        VolumeCommand::PrepareBackend {
            machine_id: machine,
            slot: 1,
            at,
        },
    )
    .unwrap();
    assert_eq!(volume.status, Some(VolumeStatus::AwaitingBackend));
    assert!(
        VolumeCommand::Attach {
            machine_id: machine,
            path: "/data".into(),
            at
        }
        .handle(&volume)
        .is_err()
    );
    assert!(
        VolumeCommand::ConfirmBackendAttachment {
            machine_id: other,
            at
        }
        .handle(&volume)
        .is_err()
    );
    decide(
        &mut volume,
        VolumeCommand::ConfirmBackendAttachment {
            machine_id: machine,
            at,
        },
    )
    .unwrap();
    assert_eq!(volume.status, Some(VolumeStatus::Attached));
    decide(
        &mut volume,
        VolumeCommand::Delete {
            at,
            purge_after: at + chrono::Duration::days(7),
        },
    )
    .unwrap();
    decide(
        &mut volume,
        VolumeCommand::Restore {
            at: at + chrono::Duration::days(1),
        },
    )
    .unwrap();
    assert_eq!(volume.status, Some(VolumeStatus::AwaitingBackend));
    decide(
        &mut volume,
        VolumeCommand::Delete {
            at,
            purge_after: at + chrono::Duration::days(7),
        },
    )
    .unwrap();
    decide(
        &mut volume,
        VolumeCommand::Purge {
            at: at + chrono::Duration::days(7),
        },
    )
    .unwrap();
    assert!(
        VolumeCommand::ConfirmBackendDeleted {
            machine_id: machine,
            at
        }
        .handle(&volume)
        .is_err()
    );
    decide(
        &mut volume,
        VolumeCommand::BeginBackendDetachment {
            machine_id: machine,
            at,
        },
    )
    .unwrap();
    assert!(
        VolumeCommand::ConfirmBackendDeleted {
            machine_id: machine,
            at
        }
        .handle(&volume)
        .is_err()
    );
    decide(
        &mut volume,
        VolumeCommand::ConfirmBackendDetachment {
            machine_id: machine,
            at,
        },
    )
    .unwrap();
    assert_eq!(volume.slot, None);
    decide(
        &mut volume,
        VolumeCommand::ConfirmBackendDeleted {
            machine_id: machine,
            at,
        },
    )
    .unwrap();
    assert_eq!(volume.status, Some(VolumeStatus::Deleted));
}
#[test]
fn declared_host_loss_never_reuses_old_bytes_or_accepts_a_detach_receipt() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let machine = Uuid::from_u128(1);
    let host = Uuid::from_u128(2);
    let actor = Uuid::from_u128(3);
    let mut volume = Volume {
        organisation_id: Some(Uuid::from_u128(4)),
        app_id: Some(Uuid::from_u128(5)),
        name: "data".into(),
        path: "/data".into(),
        size_gib: Some(1),
        machine_id: Some(machine),
        slot: Some(1),
        status: Some(VolumeStatus::Attached),
        ..Volume::default()
    };
    let loss = VolumeCommand::DeclareLost {
        host_id: host,
        host_name: "dead-host".into(),
        snapshot_id: Some("ready-snapshot".into()),
        at,
    }
    .handle(&volume)
    .unwrap();
    assert_eq!(loss.len(), 1);
    volume.apply(&loss[0]);
    assert_eq!(volume.status, Some(VolumeStatus::Lost));
    assert_eq!(volume.lost_snapshot_id.as_deref(), Some("ready-snapshot"));
    assert_eq!(volume.slot, None);
    assert!(
        VolumeCommand::DeclareLost {
            host_id: host,
            host_name: "dead-host".into(),
            snapshot_id: None,
            at,
        }
        .handle(&volume)
        .unwrap()
        .is_empty()
    );
    assert!(
        VolumeCommand::ConfirmBackendDeleted {
            machine_id: machine,
            at
        }
        .handle(&volume)
        .is_err()
    );
    assert!(
        VolumeCommand::PrepareBackend {
            machine_id: machine,
            slot: 1,
            at
        }
        .handle(&volume)
        .is_err()
    );
    let acceptance = VolumeCommand::AcceptEmptyReplacement { actor, at }
        .handle(&volume)
        .unwrap();
    volume.apply(&acceptance[0]);
    assert!(volume.empty_replacement_accepted);
    assert_eq!(volume.status, Some(VolumeStatus::Lost));
    assert!(
        VolumeCommand::AcceptEmptyReplacement { actor, at }
            .handle(&volume)
            .unwrap()
            .is_empty()
    );
    for event in (VolumeCommand::Delete {
        at,
        purge_after: at + chrono::Duration::days(7),
    })
    .handle(&volume)
    .unwrap()
    {
        volume.apply(&event);
    }
    assert!(VolumeCommand::Restore { at }.handle(&volume).is_err());
    volume.apply(
        &VolumeCommand::Purge {
            at: at + chrono::Duration::days(7),
        }
        .handle(&volume)
        .unwrap()[0],
    );
    assert!(
        VolumeCommand::ConfirmBackendDeleted {
            machine_id: machine,
            at
        }
        .handle(&volume)
        .is_err()
    );
    volume.apply(&VolumeCommand::AbandonLost { at }.handle(&volume).unwrap()[0]);
    assert_eq!(volume.status, Some(VolumeStatus::Deleted));
    assert_eq!(volume.lost_host_id, Some(host));
}
#[test]
fn a_managed_directory_on_an_ended_lease_is_lost_but_a_host_directory_is_not() {
    let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let machine = Uuid::from_u128(1);
    let mut volume = Volume {
        organisation_id: Some(Uuid::from_u128(4)),
        app_id: Some(Uuid::from_u128(5)),
        name: "data".into(),
        path: "/data".into(),
        machine_id: Some(machine),
        status: Some(VolumeStatus::Attached),
        ..Volume::default()
    };
    let loss = VolumeCommand::DeclareLost {
        host_id: machine,
        host_name: "hosted-1".into(),
        snapshot_id: None,
        at,
    };
    let mut bound = volume.clone();
    bound.source = Some("/srv/data".into());
    assert!(matches!(
        loss.clone().handle(&bound),
        Err(VolumeError::BackendNotReady)
    ));
    let events = loss.handle(&volume).unwrap();
    assert_eq!(events.len(), 1);
    volume.apply(&events[0]);
    assert_eq!(volume.status, Some(VolumeStatus::Lost));
    assert_eq!(volume.lost_host_id, Some(machine));
}
