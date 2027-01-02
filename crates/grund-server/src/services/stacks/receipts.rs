use super::*;

struct Fingerprint(hmac::Context);
impl std::io::Write for Fingerprint {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Stacks {
    pub(super) fn fingerprint(&self, value: &impl Serialize) -> Result<Vec<u8>, Error> {
        let mut writer = Fingerprint(hmac::Context::with_key(&hmac::Key::new(
            hmac::HMAC_SHA256,
            &self.state.secret.derive("stack-requests"),
        )));
        serde_json::to_writer(&mut writer, value).map_err(anyhow::Error::from)?;
        Ok(writer.0.sign().as_ref().to_vec())
    }

    pub(super) fn operation_digest(
        &self,
        request: (&str, Kind, Option<&str>, Option<u32>, Option<i64>),
        delete_volumes: bool,
    ) -> Result<Vec<u8>, Error> {
        if !delete_volumes {
            return self.fingerprint(&request);
        }
        let (name, kind, selected, target, expected) = request;
        self.fingerprint(&(name, kind, selected, target, expected, true))
    }

    pub(super) async fn replay(
        &self,
        connection: &mut PgConnection,
        org: Uuid,
        method: &str,
        request_key: &str,
        fingerprint: &[u8],
    ) -> Result<Option<StackView>, Error> {
        if !(1..=128).contains(&request_key.len())
            || !request_key
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(invalid(
                "idempotency_key",
                "use 1 to 128 printable ASCII characters",
            ));
        }
        let receipt:Option<(Vec<u8>,Json<StackView>)>=sqlx::query_as("SELECT fingerprint,response FROM grund_stack_requests WHERE organisation_id=$1 AND method=$2 AND request_key=$3 AND expires_at>clock_timestamp()")
            .bind(org).bind(method).bind(request_key).fetch_optional(connection).await?;
        match receipt {
            Some((digest, response)) if digest == fingerprint => Ok(Some(response.0)),
            Some(_) => Err(Error::IdempotencyConflict),
            None => Ok(None),
        }
    }

    pub(super) async fn receipt(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        method: &str,
        request_key: &str,
        fingerprint: &[u8],
        response: &StackView,
    ) -> Result<(), Error> {
        sqlx::query("DELETE FROM grund_stack_requests WHERE organisation_id=$1 AND method=$2 AND request_key=$3 AND expires_at<=clock_timestamp()")
            .bind(org).bind(method).bind(request_key).execute(&mut **work.sql()).await?;
        sqlx::query("INSERT INTO grund_stack_requests(organisation_id,method,request_key,fingerprint,response) VALUES($1,$2,$3,$4,$5)")
            .bind(org).bind(method).bind(request_key).bind(fingerprint).bind(Json(response)).execute(&mut **work.sql()).await?;
        Ok(())
    }

    pub(super) async fn replay_deploy(
        &self,
        org: Uuid,
        request_key: &str,
        fingerprint: &[u8],
    ) -> Result<Option<StackView>, Error> {
        let mut connection = self.state.pool.acquire().await?;
        let replayed = self
            .replay(&mut connection, org, "deploy", request_key, fingerprint)
            .await?;
        drop(connection);
        match replayed {
            Some(response) => self.public_receipt(org, response).await.map(Some),
            None => Ok(None),
        }
    }

    pub(super) async fn settle_receipt(
        &self,
        org: Uuid,
        request_key: &str,
        fingerprint: &[u8],
        response: &StackView,
    ) -> Result<StackView, Error> {
        let mut connection = self.state.pool.acquire().await?;
        sqlx::query("DELETE FROM grund_stack_requests WHERE organisation_id=$1 AND method='deploy' AND request_key=$2 AND expires_at<=clock_timestamp()")
            .bind(org).bind(request_key).execute(&mut *connection).await?;
        sqlx::query("INSERT INTO grund_stack_requests(organisation_id,method,request_key,fingerprint,response) VALUES($1,'deploy',$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(org).bind(request_key).bind(fingerprint).bind(Json(response)).execute(&mut *connection).await?;
        self.replay(&mut connection, org, "deploy", request_key, fingerprint)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the stored deploy receipt expired at once").into())
    }
}
