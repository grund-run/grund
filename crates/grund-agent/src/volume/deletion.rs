//! Erasing a managed directory or releasing a block volume, only for a
//! signed tombstone that names its owner.

use super::*;

fn delete_block(
    root: &Path,
    owners: &Path,
    app: &str,
    id: &str,
    mut record: BlockOwner,
) -> anyhow::Result<bool> {
    ensure!(
        record.app_id == app && record.volume_id == id,
        "refusing to delete another app's block volume"
    );
    if !record.deleting {
        record.deleting = true;
        records::replace_record(owners, id, "deleting", &record)?;
    }
    release_block(root, id)?;
    Ok(true)
}

/// Erase only a managed directory with a matching owner record, or unmount a
/// matching block volume and remove its empty mountpoint. Never erase guest
/// block bytes. Durable deleting records prevent ID reuse after a tombstone.
pub fn delete_managed(data_dir: &Path, app: &str, id: &str) -> anyhow::Result<bool> {
    ensure!(
        valid_id(id) && !app.is_empty(),
        "invalid volume deletion identity"
    );
    let (block_root, block_owners) = block_roots(data_dir)?;
    if let Some(record) = read_block_owner(&block_owners, id)? {
        return delete_block(&block_root, &block_owners, app, id, record);
    }
    ensure!(
        fs::symlink_metadata(block_root.join(id))
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
        "unowned block mountpoint cannot be deleted as a directory volume"
    );
    let (root, owners) = managed_roots(data_dir)?;
    let path = root.join(id);
    let dir = match directory(&path) {
        Ok(dir) => Some(dir),
        Err(error) => match fs::symlink_metadata(&path) {
            Err(absent) if absent.kind() == io::ErrorKind::NotFound => None,
            _ => return Err(error),
        },
    };
    let Some(dir) = dir else {
        return match read_owner(&owners, id)? {
            None => Ok(true),
            Some(record) if record.erasable_by(app, id) && record.deleting => Ok(true),
            _ => anyhow::bail!(
                "volume {id} directory is missing but its ownership record has not been deleted"
            ),
        };
    };
    lock_directory(&dir, true)?;
    let Some(mut record) = read_owner(&owners, id)? else {
        anyhow::bail!("volume {id} exists without ownership metadata; refusing to erase it");
    };
    ensure!(
        record.erasable_by(app, id),
        "refusing to delete another app's volume"
    );
    let meta = dir.metadata()?;
    ensure!(
        meta.dev() == record.device && meta.ino() == record.inode,
        "volume {id} directory was replaced; refusing to erase it"
    );
    if !record.deleting {
        let consumer = record.app_id.clone();
        owner_matches(&record, &consumer, id, &dir)?;
        record.deleting = true;
        records::replace_record(&owners, id, "deleting", &record)?;
    }
    fs::remove_dir_all(&path)?;
    directory(&root)?.sync_all()?;
    Ok(true)
}
