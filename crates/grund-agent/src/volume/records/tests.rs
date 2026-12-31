use super::*;

const ID: &str = "01890a5d-ac96-774b-bcce-b302099a8057";

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("grund-records-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn mount(id: &str) -> VolumeMount {
    VolumeMount {
        volume_id: id.into(),
        name: "data".into(),
        path: "/data".into(),
        ..Default::default()
    }
}

#[test]
fn a_managed_directory_follows_its_new_consumer_with_its_bytes() {
    let base = scratch("follow");
    let old = prepare(&base, &[], "app-a", &[mount(ID)])
        .unwrap()
        .remove(0);
    fs::write(Path::new(&old.source).join("marker"), b"kept").unwrap();
    let new = prepare(&base, &[], "app-b", &[mount(ID)])
        .unwrap()
        .remove(0);
    assert_eq!(new.source, old.source);
    assert_eq!(
        fs::read(Path::new(&new.source).join("marker")).unwrap(),
        b"kept"
    );
    assert!(
        verify_bind(&base, &[], &old).is_err(),
        "the previous consumer may not restart on the volume"
    );
    verify_bind(&base, &[], &new).unwrap();
    assert!(delete_managed(&base, "app-a", ID).is_err());
    assert!(Path::new(&new.source).join("marker").exists());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_record_being_deleted_is_never_claimed() {
    let base = scratch("deleting");
    let (_, owners) = managed_roots(&base).unwrap();
    let mut record = Owner {
        app_id: "app-a".into(),
        volume_id: ID.into(),
        device: 1,
        inode: 1,
        deleting: true,
    };
    create_record(&owners, ID, &record).unwrap();
    assert!(claim(&owners, ID, "app-b", &mut record).is_err());
    assert_eq!(read_owner(&owners, ID).unwrap().unwrap().app_id, "app-a");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_block_record_moves_to_its_new_consumer_and_survives_a_reread() {
    let base = scratch("block");
    let (_, owners) = block_roots(&base).unwrap();
    let mut record = BlockOwner {
        app_id: "app-a".into(),
        volume_id: ID.into(),
        deleting: false,
    };
    create_record(&owners, ID, &record).unwrap();
    assert!(create_record(&owners, ID, &record).is_err());
    claim(&owners, ID, "app-b", &mut record).unwrap();
    let stored = read_block_owner(&owners, ID).unwrap().unwrap();
    assert_eq!(
        (stored.app_id.as_str(), stored.volume_id.as_str()),
        ("app-b", ID)
    );
    assert!(!owners.join(format!("{ID}.claiming")).exists());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn any_canonical_volume_id_is_a_block_identity_not_only_an_app_derived_one() {
    assert_eq!(block_identity(ID).unwrap().to_string(), ID);
    let app = Uuid::from_u128(7);
    let legacy = Uuid::new_v5(&app, b"data").to_string();
    assert_eq!(block_identity(&legacy).unwrap().to_string(), legacy);
}
