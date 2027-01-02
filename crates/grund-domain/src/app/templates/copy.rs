//! How a PostgreSQL service serves a scratch copy (grund-docs
//! design/volume-scratch-copies.md §6): the copied cluster keeps the
//! source's role password, so before it serves, the service sets that
//! password to its own secret. Only a service that claims a live copy gets
//! this step; every other service's spec is unchanged.

use grund_config::app::spec::AppSpec;

use super::{Template, logical, set_env};

/// The password step, evaluated before the serve step.
pub const PASSWORD_STEP: &str = include_str!("../postgres-password.sh");

/// Runs [`PASSWORD_STEP`] before a PostgreSQL template's serve step. Call it
/// after [`Template::configure`].
pub fn configure(template: &Template, spec: &mut AppSpec) {
    if template.family != "postgres" {
        return;
    }
    if let Some(script) = spec.command.get_mut(2) {
        *script = logical::SCRIPT.into();
    }
    let serve = spec
        .env
        .iter()
        .find(|env| env.name == logical::SERVE)
        .map_or(include_str!("../postgres-serve.sh"), |env| {
            env.value.as_str()
        })
        .to_owned();
    if serve.starts_with(PASSWORD_STEP) {
        return;
    }
    set_env(spec, logical::SERVE, format!("{PASSWORD_STEP}{serve}"));
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod tests;
