use grund_config::stack::Definition;
use grund_domain::{
    custom_domain::DomainName,
    domain_coverage::{self, Claim, Coverage},
};
use grund_store::domain_claims;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{Error, declared};
use crate::services::stacks::invalid;

pub(super) async fn require_all(
    connection: &mut PgConnection,
    org: Uuid,
    definition: &Definition,
) -> Result<(), Error> {
    for (index, host, _) in declared::targets(definition) {
        let field = format!("stack.public[{index}].hosts");
        let name = DomainName::parse(host).map_err(|error| invalid(&field, error.to_string()))?;
        let claims: Vec<Claim> = domain_claims::covering(&mut *connection, name.as_str())
            .await?
            .into_iter()
            .map(|row| Claim {
                organisation_id: row.organisation_id,
                name: row.name,
            })
            .collect();
        if let Some(problem) = refusal(host, domain_coverage::decide(&name, org, &claims)) {
            return Err(invalid(field, problem));
        }
    }
    Ok(())
}

fn refusal(host: &str, coverage: Coverage) -> Option<String> {
    match coverage {
        Coverage::Owned { .. } => None,
        Coverage::Unverified => Some(format!(
            "{host} is not under a domain this organisation verified; add and verify {host} or a parent domain first"
        )),
        Coverage::Foreign { domain } => Some(format!(
            "{host} is under {domain}, which another organisation verified; only that organisation may bind it"
        )),
    }
}
