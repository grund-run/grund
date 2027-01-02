use super::*;

pub(in crate::volume) trait Consumed: Serialize {
    fn consumer(&mut self) -> &mut String;
    fn deleting(&self) -> bool;
    fn keep_custody(&mut self) {}
}

impl Consumed for Owner {
    fn consumer(&mut self) -> &mut String {
        &mut self.app_id
    }
    fn deleting(&self) -> bool {
        self.deleting
    }
    fn keep_custody(&mut self) {
        if self.custody.is_none() {
            self.custody = Some(self.app_id.clone());
        }
    }
}

impl Consumed for BlockOwner {
    fn consumer(&mut self) -> &mut String {
        &mut self.app_id
    }
    fn deleting(&self) -> bool {
        self.deleting
    }
}

impl Owner {
    pub(in crate::volume) fn erasable_by(&self, app: &str, id: &str) -> bool {
        self.volume_id == id && (self.app_id == app || self.custody.as_deref() == Some(app))
    }
}

pub(in crate::volume) fn claim<T: Consumed>(
    owners: &Path,
    id: &str,
    app: &str,
    record: &mut T,
) -> anyhow::Result<()> {
    ensure!(!record.deleting(), "volume {id} is being deleted");
    if record.consumer() == app {
        return Ok(());
    }
    record.keep_custody();
    *record.consumer() = app.into();
    replace_record(owners, id, "claiming", record)
}
