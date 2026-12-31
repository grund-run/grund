use super::*;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Owner {
    pub(super) app_id: String,
    pub(super) volume_id: String,
    pub(super) device: u64,
    pub(super) inode: u64,
    #[serde(default)]
    pub(super) deleting: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BlockOwner {
    pub(super) app_id: String,
    pub(super) volume_id: String,
    #[serde(default)]
    pub(super) deleting: bool,
}

pub(super) trait Consumed: Serialize {
    fn consumer(&mut self) -> &mut String;
    fn deleting(&self) -> bool;
}

impl Consumed for Owner {
    fn consumer(&mut self) -> &mut String {
        &mut self.app_id
    }
    fn deleting(&self) -> bool {
        self.deleting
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

pub(super) fn owner_path(owners: &Path, id: &str) -> PathBuf {
    owners.join(format!("{id}.json"))
}

fn read_record<T: serde::de::DeserializeOwned>(
    owners: &Path,
    id: &str,
) -> anyhow::Result<Option<T>> {
    let path = owner_path(owners, id);
    let dir = directory(owners)?;
    let name = CString::new(format!("{id}.json"))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(e).with_context(|| format!("open owner record {}", path.display()));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    ensure!(
        file.metadata()?.is_file(),
        "{} is not an owner record",
        path.display()
    );
    Ok(Some(serde_json::from_reader(file).with_context(|| {
        format!("read owner record {}", path.display())
    })?))
}

pub(super) fn read_owner(owners: &Path, id: &str) -> anyhow::Result<Option<Owner>> {
    read_record(owners, id)
}

pub(super) fn read_block_owner(owners: &Path, id: &str) -> anyhow::Result<Option<BlockOwner>> {
    read_record(owners, id)
}

pub(super) fn create_record<T: Serialize>(
    owners: &Path,
    id: &str,
    record: &T,
) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(owner_path(owners, id))
        .with_context(|| format!("record the owner of volume {id}"))?;
    serde_json::to_writer(&mut file, record)?;
    file.sync_all()?;
    directory(owners)?.sync_all()?;
    Ok(())
}

pub(super) fn replace_record<T: Serialize>(
    owners: &Path,
    id: &str,
    step: &str,
    record: &T,
) -> anyhow::Result<()> {
    let temp = owners.join(format!("{id}.{step}"));
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("discard an interrupted owner record"),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .with_context(|| format!("write the {step} record of volume {id}"))?;
    serde_json::to_writer(&mut file, record)?;
    file.sync_all()?;
    fs::rename(&temp, owner_path(owners, id))?;
    directory(owners)?.sync_all()?;
    Ok(())
}

pub(super) fn claim<T: Consumed>(
    owners: &Path,
    id: &str,
    app: &str,
    record: &mut T,
) -> anyhow::Result<()> {
    ensure!(!record.deleting(), "volume {id} is being deleted");
    if record.consumer() == app {
        return Ok(());
    }
    *record.consumer() = app.into();
    replace_record(owners, id, "claiming", record)
}
