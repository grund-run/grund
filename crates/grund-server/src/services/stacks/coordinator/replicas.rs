use super::*;

pub(super) fn replica_ready(
    row: &apps::ReplicaRow,
    release: u32,
    min_ready: u32,
    now: DateTime<Utc>,
    seen: Option<DateTime<Utc>>,
) -> bool {
    row.release == release as i32
        && row.state == "running"
        && row.observed_state.as_deref() == Some("running")
        && row.ready == Some(true)
        && row
            .ready_since
            .is_some_and(|since| now - since >= Duration::seconds(i64::from(min_ready)))
        && seen.is_some_and(|seen| now - seen <= grund_domain::app::placement::UNREACHABLE_AFTER)
}

pub(super) fn replicas_ready(
    rows: &[apps::ReplicaRow],
    release: u32,
    (copies, min_ready): (u32, u32),
    (now, old_gone): (DateTime<Utc>, bool),
    seen: impl Fn(Option<DateTime<Utc>>) -> Option<DateTime<Utc>>,
) -> bool {
    let ready = rows
        .iter()
        .filter(|row| replica_ready(row, release, min_ready, now, seen(row.last_seen_at)))
        .count();
    ready == copies as usize && (!old_gone || rows.len() == ready)
}
