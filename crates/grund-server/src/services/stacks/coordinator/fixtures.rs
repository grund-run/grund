use super::fixture_apps::app;
use super::*;

pub struct Fleet {
    pub orgs: Vec<Org>,
}

pub struct Org {
    pub id: Uuid,
    pub stacks: Vec<Uuid>,
}

pub async fn fleet(
    state: &State,
    orgs: usize,
    count: usize,
    revisions: u32,
) -> anyhow::Result<Fleet> {
    let mut seeded = Vec::with_capacity(orgs);
    for index in 0..orgs {
        seeded.push(org(state, index, count, revisions).await?);
    }
    Ok(Fleet { orgs: seeded })
}

async fn org(state: &State, index: usize, count: usize, revisions: u32) -> anyhow::Result<Org> {
    let (id, machine) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) VALUES($1,$2,'personal',clock_timestamp(),1)")
        .bind(id).bind(format!("coordinated-{index}")).execute(&state.pool).await?;
    sqlx::query("INSERT INTO grund_machines(machine_id,pool,home_organisation_id,name,state,public_key,pool_organisation_id,pool_name,minted_by,registered_at,key_registered_at,stream_version) VALUES($1,'organisation',$2,$3,'active',md5($1::text)||md5($2::text),$2,$3,'test',clock_timestamp(),clock_timestamp(),1)")
        .bind(machine).bind(id).bind(format!("worker-{index}")).execute(&state.pool).await?;
    heartbeat(state, machine, Utc::now() + Duration::hours(1)).await?;
    let mut stacks = Vec::with_capacity(count);
    for number in 0..count {
        stacks.push(stack(state, (id, machine), number, revisions).await?);
    }
    Ok(Org { id, stacks })
}

pub async fn heartbeat(state: &State, machine: Uuid, at: DateTime<Utc>) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO grund_machine_presence(machine_id,last_seen_at) VALUES($1,$2) ON CONFLICT(machine_id) DO UPDATE SET last_seen_at=$2")
        .bind(machine).bind(at).execute(&state.pool).await?;
    Ok(())
}

async fn stack(
    state: &State,
    (org, machine): (Uuid, Uuid),
    index: usize,
    revisions: u32,
) -> anyhow::Result<Uuid> {
    let id = Uuid::now_v7();
    let at = Utc::now();
    let mut work = Work::begin(&state.events, Uuid::now_v7(), "test").await?;
    work.allow_stack(id);
    let name = format!("stack-{index}");
    let create = Command::Create {
        organisation_id: org,
        name: name.clone(),
    };
    work.stack(id, create).await?;
    let mut services = BTreeMap::new();
    for member in ["producer", "consumer"] {
        let app_name = format!("{member}-{index}");
        let service = app(&mut work, (org, id, machine), &app_name, member, at).await?;
        services.insert(member.to_string(), service);
    }
    for number in 1..=revisions.max(1) {
        revise(&mut work, (id, machine), &name, number, &services).await?;
    }
    work.commit().await?;
    Ok(id)
}

async fn revise(
    work: &mut Work<'_>,
    (id, machine): (Uuid, Uuid),
    name: &str,
    number: u32,
    services: &BTreeMap<String, Service>,
) -> anyhow::Result<()> {
    let at = Utc::now();
    let revision = Revision {
        number,
        yaml: format!("stack:\n  name: {name}\n"),
        services: services.clone(),
        public_service: None,
        public_port: None,
        created_at: at,
        created_by: Uuid::nil(),
        rollback_of: None,
    };
    let order = vec!["producer".into(), "consumer".into()];
    let op = operation(Kind::Deploy, number, number - 1, order, at);
    let operation_id = op.id;
    let revise = Command::Revise {
        revision,
        operation: op.clone(),
    };
    work.stack(id, revise).await?;
    let advance = Command::Advance {
        operation: op,
        status: Status::Deploying,
        machine_id: Some(machine),
        failure: None,
    };
    work.stack(id, advance).await?;
    let complete = Command::Complete {
        operation_id,
        applied_revision: number,
        status: Status::Ready,
        purge_after: None,
        failure: None,
    };
    work.stack(id, complete).await?;
    Ok(())
}
