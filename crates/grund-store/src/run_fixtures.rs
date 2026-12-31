use chrono::{Duration, Utc};
use grund_domain::{
    app::{Release, ReleaseSource},
    run::Request,
};
use sqlx::{PgPool, types::Json};
use uuid::Uuid;

pub async fn request(pool: &PgPool) -> anyhow::Result<Request> {
    let declared =
        grund_config::app::file::parse_app("apps:\n  web:\n    image: nginx:1\n", "web")?;
    let at = Utc::now();
    let app = Uuid::now_v7();
    let release = Release {
        number: 1,
        spec: declared.spec,
        image_digest: format!("sha256:{}", "a".repeat(64)),
        platforms: vec![],
        exposed_ports: None,
        secret_versions: vec![],
        source: ReleaseSource::File,
        rollback_of: None,
        note: String::new(),
        created_by: Uuid::nil(),
        created_at: at,
        external_release: None,
        request: None,
    };
    sqlx::query("INSERT INTO grund_releases(app_id,number,spec,image_digest,source,created_by,created_at) VALUES($1,1,$2,$3,'file',$4,$5)")
        .bind(app).bind(Json(&release.spec)).bind(&release.image_digest).bind(Uuid::nil()).bind(at).execute(pool).await?;
    Ok(Request {
        organisation_id: Uuid::now_v7(),
        stack_id: Uuid::now_v7(),
        stack_name: "prod".into(),
        service: "web".into(),
        stack_revision: 1,
        app_id: app,
        app_name: "backing-web".into(),
        release,
        settings: Default::default(),
        machine_id: Uuid::now_v7(),
        requester_id: Uuid::now_v7(),
        attempt_id: Uuid::now_v7(),
        requested_at: at,
        deadline: at + Duration::minutes(10),
    })
}
