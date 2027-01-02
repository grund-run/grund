use super::*;

impl Stacks {
    pub(super) async fn require_scope(
        &self,
        org: Uuid,
        stack: Uuid,
        apps: &[String],
    ) -> Result<(), Error> {
        if !store::allowed(&self.state.pool, org, stack, apps).await? {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(super) async fn require_file_scope(
        &self,
        org: Uuid,
        yaml: &str,
        allowed_apps: Option<&[String]>,
    ) -> Result<(), Error> {
        let Some(apps) = allowed_apps else {
            return Ok(());
        };
        let name = stack::parse(yaml)?.name;
        let row = store::by_name(&self.state.pool, org, &name)
            .await?
            .ok_or(Error::NotFound)?;
        self.require_scope(org, row.stack_id, apps).await
    }
}
