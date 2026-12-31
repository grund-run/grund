use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    Decided, Departure, Organisation, OrganisationCommand, OrganisationError, OrganisationEvent,
    Role,
};

pub(super) fn managing(
    organisation: &Organisation,
    actor: Uuid,
) -> Result<Role, OrganisationError> {
    match organisation.role_of(actor) {
        Some(role) if role.manages_members() => Ok(role),
        _ => Err(OrganisationError::NotAllowed),
    }
}

pub(super) fn handle(organisation: &Organisation, command: OrganisationCommand) -> Decided {
    match command {
        OrganisationCommand::ChangeRole {
            actor,
            account_id,
            role,
            at,
        } => change_role(organisation, actor, account_id, role, at),
        OrganisationCommand::RemoveMember {
            actor,
            account_id,
            at,
        } => remove_member(organisation, actor, account_id, at),
        command @ OrganisationCommand::OperatorChangeOwnership { .. } => {
            super::ownership::change(organisation, command)
        }
        _ => unreachable!("only membership commands come here"),
    }
}

fn change_role(
    organisation: &Organisation,
    actor: Uuid,
    account_id: Uuid,
    role: Role,
    at: DateTime<Utc>,
) -> Decided {
    let actor_role = managing(organisation, actor)?;
    let current = organisation
        .role_of(account_id)
        .ok_or(OrganisationError::NoSuchMember)?;
    if current == role {
        return Ok(vec![]);
    }
    if (current == Role::Owner || role == Role::Owner) && actor_role != Role::Owner {
        return Err(OrganisationError::NotAllowed);
    }
    if current == Role::Owner && organisation.owners() == 1 {
        return Err(OrganisationError::LastOwner);
    }
    Ok(vec![OrganisationEvent::MemberRoleChanged {
        account_id,
        role,
        changed_by: actor,
        changed_at: at,
    }])
}

fn remove_member(
    organisation: &Organisation,
    actor: Uuid,
    account_id: Uuid,
    at: DateTime<Utc>,
) -> Decided {
    let current = organisation
        .role_of(account_id)
        .ok_or(OrganisationError::NoSuchMember)?;
    let departure = if actor == account_id {
        Departure::Left
    } else {
        let actor_role = managing(organisation, actor)?;
        if current == Role::Owner && actor_role != Role::Owner {
            return Err(OrganisationError::NotAllowed);
        }
        Departure::Removed
    };
    if current == Role::Owner && organisation.owners() == 1 {
        return Err(OrganisationError::LastOwner);
    }
    Ok(vec![OrganisationEvent::MemberRemoved {
        account_id,
        departure,
        removed_by: actor,
        removed_at: at,
    }])
}
