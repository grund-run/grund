use super::{
    Decided, Organisation, OrganisationCommand, OrganisationError, OrganisationEvent, Role,
};

pub(super) fn change(organisation: &Organisation, command: OrganisationCommand) -> Decided {
    let OrganisationCommand::OperatorChangeOwnership {
        operator_organisation,
        organisation_id,
        actor,
        target,
        new_role,
        expected_role,
        reason,
        at,
    } = command
    else {
        unreachable!("only an ownership change comes here")
    };
    if operator_organisation == organisation_id {
        return Err(OrganisationError::OperatorOrganisation);
    }
    let old_role = organisation.role_of(target);
    allowed_ownership_change(organisation, old_role, expected_role, new_role)?;
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 2000 {
        return Err(OrganisationError::InvalidOwnershipReason);
    }
    let previous_owners = organisation
        .members
        .iter()
        .filter(|member| member.role == Role::Owner)
        .map(|member| member.account_id)
        .collect();
    Ok(vec![OrganisationEvent::OperatorOwnershipChanged {
        operator_organisation,
        organisation_id,
        actor,
        target,
        old_role,
        new_role,
        previous_owners,
        reason: reason.to_owned(),
        occurred_at: at,
    }])
}

fn allowed_ownership_change(
    organisation: &Organisation,
    old_role: Option<Role>,
    expected_role: Option<Role>,
    new_role: Option<Role>,
) -> Result<(), OrganisationError> {
    if old_role != expected_role {
        return Err(OrganisationError::OwnershipConflict);
    }
    if old_role == new_role || (new_role != Some(Role::Owner) && old_role != Some(Role::Owner)) {
        return Err(OrganisationError::InvalidOwnershipChange);
    }
    if old_role == Some(Role::Owner) && organisation.owners() == 1 {
        return Err(OrganisationError::LastOwner);
    }
    Ok(())
}
