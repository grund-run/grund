//! Telling the operator a daily cap started refusing: a warning in the log,
//! and one notification a day per cap to the operator organisation's
//! members (the extension's, else the reserved `admin` organisation).

use chrono::Utc;
use uuid::Uuid;

use super::host::Host;

const KIND: &str = "operator.signup_cap_reached";

/// Logs and notifies. Never fails: an alert must not turn into a refused
/// request of its own.
pub async fn cap_reached(host: &impl Host, cap: &'static str, limit: u32) {
    tracing::warn!(
        target: "grund::signup_guard",
        cap,
        limit,
        "daily cap reached; refusing until the next UTC day"
    );
    if let Err(error) = notify(host, cap).await {
        tracing::warn!(error = %error, cap, "could not notify the operator of the daily cap");
    }
}

/// The organisation whose members hear operator alerts: the extension's,
/// else the reserved `admin` organisation.
pub async fn operator(host: &impl Host) -> anyhow::Result<Option<Uuid>> {
    if let Some(organisation_id) = host.operator().await? {
        return Ok(Some(organisation_id));
    }
    Ok(sqlx::query_scalar(
        "SELECT organisation_id FROM grund_organisations WHERE slug = 'admin' AND deleted_at IS NULL",
    )
    .fetch_optional(host.pool())
    .await?)
}

/// The notification's source: one per cap per UTC day, so a repeat that
/// day is deduplicated.
pub fn source_id(cap: &str, day: chrono::NaiveDate) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_OID,
        format!("grund.signup-cap.{cap}.{day}").as_bytes(),
    )
}

async fn notify(host: &impl Host, cap: &'static str) -> anyhow::Result<()> {
    let Some(organisation_id) = operator(host).await? else {
        return Ok(());
    };
    let now = Utc::now();
    let mut tx = host.pool().begin().await?;
    grund_store::notifications::emit_operator(
        &mut tx,
        organisation_id,
        KIND,
        source_id(cap, now.date_naive()),
        cap,
        "/notifications",
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
