use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::Context;
use sqlx::Connection;

use super::database_name::{fresh_name, sweepable, unix_now};

pub struct TestDatabase {
    pub admin: String,
    pub name: String,
    pub url: String,
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        drop_database(self.admin.clone(), self.name.clone());
    }
}

pub async fn create(admin: &str, prefix: &str, hex: &str) -> anyhow::Result<TestDatabase> {
    let mut connection = sqlx::PgConnection::connect(admin).await.with_context(|| {
        format!("connect to the test PostgreSQL ({admin}): is the development one up?")
    })?;
    static SWEPT: AtomicBool = AtomicBool::new(false);
    if !SWEPT.swap(true, Ordering::SeqCst) {
        sweep(&mut connection, prefix).await;
    }
    let name = fresh_name(prefix, unix_now(), hex);
    execute(&mut connection, format!("CREATE DATABASE \"{name}\"")).await?;
    let (base, _) = admin
        .rsplit_once('/')
        .context("the test PostgreSQL URL has no database name")?;
    Ok(TestDatabase {
        admin: admin.to_string(),
        url: format!("{base}/{name}"),
        name,
    })
}

async fn sweep(connection: &mut sqlx::PgConnection, prefix: &str) {
    let candidates: Vec<String> = match sqlx::query_scalar(
        "SELECT datname::text FROM pg_database d WHERE datname LIKE $1 \
         AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.datid = d.oid)",
    )
    .bind(format!("{prefix}\\_accept\\_%"))
    .fetch_all(&mut *connection)
    .await
    {
        Ok(names) => names,
        Err(error) => return eprintln!("test database sweep: list leftovers: {error}"),
    };
    let now = unix_now();
    for name in candidates
        .iter()
        .filter(|name| sweepable(prefix, name, now))
    {
        let statement = format!("DROP DATABASE IF EXISTS \"{name}\"");
        if let Err(error) = execute(connection, statement).await {
            eprintln!("test database sweep: keep {name}: {error:#}");
        }
    }
}

fn drop_database(admin: String, name: String) {
    let label = name.clone();
    let dropped = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let mut connection = sqlx::PgConnection::connect(&admin).await?;
            // A killed test server can leave a prepared decision blocking slot creation
            // cluster-wide. Only discard these in our own doomed fixture database.
            sqlx::query("SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE datname=$1 AND pid<>pg_backend_pid()")
                .bind(&name)
                .execute(&mut connection)
                .await?;
            let abandoned: Vec<String> = sqlx::query_scalar(
                "SELECT format('ROLLBACK PREPARED %L',gid) FROM pg_prepared_xacts
                 WHERE database=$1 AND owner=current_user AND gid LIKE 'grund:%'",
            ).bind(&name).fetch_all(&mut connection).await?;
            if !abandoned.is_empty() {
                let (base, _) = admin.rsplit_once('/').context("missing admin database")?;
                let mut disposable = sqlx::PgConnection::connect(&format!("{base}/{name}")).await?;
                for rollback in abandoned {
                    execute(&mut disposable, rollback).await?;
                }
                disposable.close().await?;
            }
            let statement = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
            tokio::time::timeout(Duration::from_secs(30), execute(&mut connection, statement))
                .await
                .context("timed out")?
        })
    })
    .join();
    match dropped {
        Ok(Ok(())) => {}
        Ok(Err(error)) => eprintln!("test database {label} was not dropped: {error:#}"),
        Err(_) => eprintln!("test database {label} was not dropped: the drop thread panicked"),
    }
}

async fn execute(connection: &mut sqlx::PgConnection, statement: String) -> anyhow::Result<()> {
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(connection)
        .await?;
    Ok(())
}
