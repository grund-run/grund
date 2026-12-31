use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    Decided, INVITATION_TTL, MAX_PENDING_INVITATIONS, Organisation, OrganisationCommand,
    OrganisationError, OrganisationEvent, PendingInvitation, Role, Withdrawal,
    membership::managing,
};

pub(super) fn handle(organisation: &Organisation, command: OrganisationCommand) -> Decided {
    match command {
        OrganisationCommand::Invite {
            actor,
            invitation_id,
            email_digest,
            role,
            at,
        } => invite(organisation, actor, (invitation_id, email_digest, role), at),
        OrganisationCommand::RevokeInvitation {
            actor,
            invitation_id,
            at,
        } => {
            managing(organisation, actor)?;
            if organisation.open_invitation(invitation_id, at).is_none() {
                return Err(OrganisationError::NoSuchInvitation);
            }
            Ok(vec![withdrawn(
                invitation_id,
                Withdrawal::Revoked,
                actor,
                at,
            )])
        }
        OrganisationCommand::DeclineInvitation {
            invitation_id,
            account_id,
            email_digest,
            at,
        } => {
            addressed(organisation, invitation_id, &email_digest, at)?;
            Ok(vec![withdrawn(
                invitation_id,
                Withdrawal::Declined,
                account_id,
                at,
            )])
        }
        OrganisationCommand::AcceptInvitation {
            invitation_id,
            account_id,
            email_digest,
            at,
        } => {
            let invitation = addressed(organisation, invitation_id, &email_digest, at)?;
            if organisation.role_of(account_id).is_some() {
                return Err(OrganisationError::AlreadyMember);
            }
            Ok(vec![
                OrganisationEvent::InvitationAccepted {
                    invitation_id,
                    account_id,
                    accepted_at: at,
                },
                OrganisationEvent::MemberAdded {
                    account_id,
                    role: invitation.role,
                    added_at: at,
                },
            ])
        }
        _ => unreachable!("only invitation commands come here"),
    }
}

fn invite(
    organisation: &Organisation,
    actor: Uuid,
    (invitation_id, email_digest, role): (Uuid, String, Role),
    at: DateTime<Utc>,
) -> Decided {
    managing(organisation, actor)?;
    if role == Role::Owner {
        return Err(OrganisationError::OwnerByInvitation);
    }
    let replaced: Vec<Uuid> = organisation
        .open_invitations(at)
        .filter(|i| i.email_digest == email_digest)
        .map(|i| i.invitation_id)
        .collect();
    let open = organisation.open_invitations(at).count() - replaced.len();
    if open >= MAX_PENDING_INVITATIONS {
        return Err(OrganisationError::TooManyInvitations);
    }
    let mut events: Vec<OrganisationEvent> = replaced
        .into_iter()
        .map(|invitation_id| withdrawn(invitation_id, Withdrawal::Replaced, actor, at))
        .collect();
    events.push(OrganisationEvent::InvitationIssued {
        invitation_id,
        email_digest,
        role,
        invited_by: actor,
        issued_at: at,
        expires_at: at + INVITATION_TTL,
    });
    Ok(events)
}

fn addressed<'a>(
    organisation: &'a Organisation,
    invitation_id: Uuid,
    email_digest: &str,
    at: DateTime<Utc>,
) -> Result<&'a PendingInvitation, OrganisationError> {
    let invitation = organisation
        .open_invitation(invitation_id, at)
        .ok_or(OrganisationError::NoSuchInvitation)?;
    if invitation.email_digest != email_digest {
        return Err(OrganisationError::WrongAddress);
    }
    Ok(invitation)
}

fn withdrawn(
    invitation_id: Uuid,
    withdrawal: Withdrawal,
    by: Uuid,
    at: DateTime<Utc>,
) -> OrganisationEvent {
    OrganisationEvent::InvitationWithdrawn {
        invitation_id,
        withdrawal,
        withdrawn_by: by,
        withdrawn_at: at,
    }
}
