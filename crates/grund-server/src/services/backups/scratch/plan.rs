use grund_store::{
    backup::restore,
    volume_copies::{self, Copy},
    volumes::{self, Receipt, VolumeRow},
    work::Work,
};
use uuid::Uuid;

use super::{
    ScratchRequest, checks,
    error::{ScratchError, missing, refused},
    machine, source,
};

pub(super) struct Plan {
    pub source: VolumeRow,
    pub snapshot: String,
    pub machine: Uuid,
    pub name: String,
}

pub(super) async fn lock(work: &mut Work<'_>, org: Uuid) -> Result<(), ScratchError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("grund-scratch-copies:{org}"))
        .execute(&mut **work.sql())
        .await?;
    Ok(())
}

pub(super) async fn replay(
    work: &mut Work<'_>,
    org: Uuid,
    (key, hash): (&str, &[u8]),
    id: Uuid,
) -> Result<Option<Copy>, ScratchError> {
    match volumes::reserve_receipt(work.sql(), org, Uuid::nil(), key, "scratch", hash, id).await? {
        Receipt::New => Ok(None),
        Receipt::Existing(copy) => {
            volume_copies::one(&mut **work.sql(), org, volume_copies::Key::Volume(copy))
                .await?
                .map(Some)
                .ok_or_else(|| missing("that scratch copy has already ended"))
        }
        Receipt::Conflict => Err(ScratchError::Conflict),
    }
}

pub(super) async fn plan(
    work: &mut Work<'_>,
    org: Uuid,
    r: &ScratchRequest,
    copy: Uuid,
) -> Result<Plan, ScratchError> {
    let source = source::resolve(work.sql(), org, &r.source).await?;
    let named = source.row.volume_name.as_deref().unwrap_or(&r.source);
    let name = checks::copy_name(r.name.clone(), named, copy)?;
    let machine = checks::source_machine(&source)?;
    let id = source.row.volume_id;
    let snapshot = checks::point(work.sql(), (org, id), r.snapshot.clone()).await?;
    if !restore::eligible_machine(&mut **work.sql(), org, machine).await? {
        return Err(refused(
            "the source's machine cannot hold a copy now: it is offline, cordoned or has no volume support",
        ));
    }
    let presence = machine::presence(work.sql(), machine).await?;
    presence.check(source.row.measured_bytes)?;
    checks::names_free(work.sql(), org, (&name, &r.stack)).await?;
    work.load_volume(id).await?;
    Ok(Plan {
        source: source.row,
        snapshot,
        machine,
        name,
    })
}
