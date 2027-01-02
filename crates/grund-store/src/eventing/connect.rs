use mire::{Database, store::EventStore};
use sqlx::{ConnectOptions, postgres::PgSslMode};

use super::{Failure, Log};

impl Log {
    pub async fn database(&self) -> Result<&Database, Failure> {
        self.shared
            .database
            .get_or_try_init(|| async {
                let options = self.pool().connect_options();
                let mut url = options.to_url_lossy();
                let root = url
                    .query_pairs()
                    .find(|(k, _)| k == "sslrootcert")
                    .map(|(_, v)| v.into_owned());
                if url
                    .query_pairs()
                    .any(|(k, _)| matches!(k.as_ref(), "sslcert" | "sslkey"))
                {
                    return Err(Failure::Invalid(
                        "Mire cannot use client certificate authentication",
                    ));
                }
                url.set_query(None);
                url.query_pairs_mut()
                    .append_pair("application_name", "grund-mire");
                if let Some(value) = options.get_options() {
                    url.query_pairs_mut().append_pair("options", value);
                    let query = url.query().unwrap().replace('+', "%20");
                    url.set_query(Some(&query));
                }
                let mut db = Database::connect(url.as_str())?
                    .with_schema("public")?
                    .with_max_connections(12);
                if !matches!(
                    options.get_ssl_mode(),
                    PgSslMode::Disable | PgSslMode::Allow | PgSslMode::Prefer
                ) || root.is_some()
                {
                    let root = root.ok_or(Failure::Invalid("Mire TLS requires sslrootcert"))?;
                    let pem = std::fs::read(root).map_err(sqlx::Error::Io)?;
                    db = db.with_tls_root_certificates(&pem)?;
                }
                Ok(db)
            })
            .await
    }

    pub async fn native(&self) -> Result<&EventStore, Failure> {
        self.shared
            .native
            .get_or_try_init(|| {
                Box::pin(async {
                    Ok(EventStore::connect(self.database().await?)
                        .await?
                        .opened()
                        .await?)
                })
            })
            .await
    }
}
