use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{App, AppCommand, AppError, AppEvent};

mod current;
mod release;

impl mire::Command for AppCommand {
    const KIND: &'static str = "grund-app.command";

    type Aggregate = App;
    type Error = AppError;
    type Events = Vec<AppEvent>;

    fn handle(self, app: &App) -> Result<Vec<AppEvent>, AppError> {
        if let AppCommand::Create {
            actor,
            organisation_id,
            name,
            settings,
            at,
        } = self
        {
            if app.exists {
                return Err(AppError::AlreadyExists);
            }
            return Ok(vec![AppEvent::Created {
                organisation_id,
                name,
                settings,
                created_by: actor,
                created_at: at,
            }]);
        }
        if !app.exists {
            return Err(AppError::NotFound);
        }
        if app.deleted {
            return deleted(self, app);
        }
        live(self, app)
    }
}

fn deleted(command: AppCommand, app: &App) -> Result<Vec<AppEvent>, AppError> {
    match command {
        AppCommand::Restore { actor, at } if app.purge_after.is_some_and(|due| at < due) => {
            Ok(vec![AppEvent::Restored {
                restored_by: actor,
                restored_at: at,
            }])
        }
        AppCommand::Purge { at } if app.purge_after.is_some_and(|due| at >= due) => {
            Ok(vec![AppEvent::Purged { purged_at: at }])
        }
        _ => Err(AppError::NotFound),
    }
}

fn live(command: AppCommand, app: &App) -> Result<Vec<AppEvent>, AppError> {
    match command {
        AppCommand::Create { .. } => unreachable!("handled above"),
        AppCommand::AssignStack { stack_id, at } => match app.stack_owner {
            Some(owner) if owner == stack_id => Ok(Vec::new()),
            Some(stack_id) => Err(AppError::StackOwned { stack_id }),
            None => Ok(vec![AppEvent::StackOwnershipAssigned { stack_id, at }]),
        },
        AppCommand::Configure {
            actor,
            settings,
            at,
        } => Ok((app.settings != settings)
            .then_some(AppEvent::Configured {
                settings,
                configured_by: actor,
                configured_at: at,
            })
            .into_iter()
            .collect()),
        AppCommand::Restart {
            actor,
            expected_release,
            secret_versions,
            rollout_id,
            at,
        } => current::restart(
            app,
            actor,
            expected_release,
            secret_versions,
            (rollout_id, at),
        ),
        AppCommand::ResumeCurrent {
            expected_release,
            at,
        } => current::resume_current(app, expected_release, at),
        command @ AppCommand::Release { .. } => release::release(app, command),
        AppCommand::Delete {
            actor,
            at,
            purge_after,
        } => Ok(delete(app, actor, at, purge_after)),
        AppCommand::Restore { .. } | AppCommand::Purge { .. } => Err(AppError::NotFound),
    }
}

fn delete(app: &App, actor: Uuid, at: DateTime<Utc>, purge_after: DateTime<Utc>) -> Vec<AppEvent> {
    let deleted = AppEvent::Deleted {
        deleted_by: actor,
        deleted_at: at,
        purge_after: Some(purge_after),
    };
    let removed = app.replicas.iter().map(|replica| AppEvent::ReplicaRemoved {
        replica_id: replica.replica_id,
        removed_at: at,
    });
    [deleted].into_iter().chain(removed).collect()
}
