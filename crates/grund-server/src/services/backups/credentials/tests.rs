use chrono::Utc;

use super::*;
use crate::secrets::SecretKey;

pub(in crate::services::backups) fn config(credentials: &Credentials, seal: i16) -> BackupConfig {
    let mut c = BackupConfig {
        organisation_id: Uuid::now_v7(),
        app_id: Uuid::now_v7(),
        volume_id: Uuid::now_v7(),
        endpoint: "https://s3.example".into(),
        bucket: "bucket".into(),
        repo_prefix: "grund/x".into(),
        sealed_access_key: vec![],
        sealed_secret: vec![],
        sealed_password: vec![],
        sealed_session: None,
        version: 4,
        credential_seal: seal,
        next_due_at: Utc::now(),
        last_success_at: None,
        last_verified_at: None,
        last_probe_at: None,
        last_error: None,
    };
    let associated: Associated = if seal == CURRENT { current } else { app_bound };
    let binding = Binding::from(&c);
    let sealed = |field: &str, plain: &str| {
        let aad = associated(&binding, field);
        sealing::seal(&credentials.key, aad.as_bytes(), plain.as_bytes())
    };
    c.sealed_access_key = sealed("access", "AKIA");
    c.sealed_secret = sealed("secret", "shh");
    c.sealed_password = sealed("password", "restic");
    c.sealed_session = Some(sealed("session", "token"));
    c
}

fn moved(c: &BackupConfig) -> [BackupConfig; 3] {
    [
        BackupConfig {
            organisation_id: Uuid::now_v7(),
            ..c.clone()
        },
        BackupConfig {
            volume_id: Uuid::now_v7(),
            ..c.clone()
        },
        BackupConfig {
            version: 5,
            ..c.clone()
        },
    ]
}

#[test]
fn both_sealings_open_only_as_their_own_organisation_volume_version_and_field() {
    let credentials = Credentials::new(&SecretKey::generate());
    for seal in [APP_BOUND, CURRENT] {
        let c = config(&credentials, seal);
        assert_eq!(
            credentials.open(&c, "secret", &c.sealed_secret).unwrap(),
            "shh"
        );
        for other in moved(&c) {
            assert!(
                credentials
                    .open(&other, "secret", &c.sealed_secret)
                    .is_err()
            );
        }
        assert!(credentials.open(&c, "access", &c.sealed_secret).is_err());
        let relabelled = BackupConfig {
            credential_seal: if seal == CURRENT { APP_BOUND } else { CURRENT },
            ..c.clone()
        };
        assert!(
            credentials
                .open(&relabelled, "secret", &c.sealed_secret)
                .is_err()
        );
    }
    let c = config(&credentials, CURRENT);
    let other_app = BackupConfig {
        app_id: Uuid::now_v7(),
        ..c.clone()
    };
    assert_eq!(
        credentials
            .open(&other_app, "secret", &c.sealed_secret)
            .unwrap(),
        "shh",
        "the current sealing does not bind the app"
    );
    let unknown = BackupConfig {
        credential_seal: 3,
        ..c.clone()
    };
    assert!(
        credentials
            .open(&unknown, "secret", &c.sealed_secret)
            .is_err()
    );
}

#[test]
fn what_is_sealed_now_opens_as_the_sealing_it_records() {
    let credentials = Credentials::new(&SecretKey::generate());
    let c = BackupConfig {
        credential_seal: WRITTEN,
        ..config(&credentials, WRITTEN)
    };
    let sealed = credentials.seal(&Binding::from(&c), "password", "restic");
    assert_eq!(credentials.open(&c, "password", &sealed).unwrap(), "restic");
}
