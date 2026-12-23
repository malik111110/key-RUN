use crate::{
    audit,
    model::{self, Credential, HttpAuth, Method, Operation, Provider, Route, Secret, Vault},
    protocol::{self, Request},
    vault::Store,
};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};
use tokio::io::AsyncWriteExt;

const PASSWORD: &str = "test vault master phrase";
const TOKEN: &str = "synthetic-token-for-tests-437";

fn store() -> (tempfile::TempDir, Store) {
    let root = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let temp = tempfile::Builder::new()
        .prefix("kru-")
        .tempdir_in(root)
        .unwrap();
    let store = Store {
        directory: temp.path().join("vault"),
    };
    (temp, store)
}

fn http() -> Credential {
    Credential {
        approval: false,
        provider: Provider::Http {
            origin: "https://example.test".into(),
            ca: None,
            auth: HttpAuth::Bearer {
                token: Secret::new(TOKEN.into()),
            },
            routes: vec![Route {
                method: Method::Get,
                path: "/user".into(),
            }],
        },
    }
}

fn request(method: Method, path: &str) -> Operation {
    Operation::Http {
        alias: "github".into(),
        method,
        path: path.into(),
    }
}

#[test]
fn exact_operation_policy() {
    let mut vault = Vault::default();
    vault.credentials.insert("github".into(), http());
    assert!(request(Method::Get, "/user").resolve(&vault).is_some());
    assert!(request(Method::Post, "/user").resolve(&vault).is_none());
    assert!(
        Operation::Ssh {
            alias: "github".into(),
            action: "status".into()
        }
        .resolve(&vault)
        .is_none()
    );
    for path in [
        "/USER",
        "/user/",
        "//other.test/user",
        "/../user",
        "/./user",
        "/%2e/user",
        "/user?q=x",
        "/user#f",
        "https://example.test/user",
        "/user\\@other.test",
    ] {
        assert!(request(Method::Get, path).resolve(&vault).is_none());
    }
    assert!(model::normalize_origin("https://example.test:8443").is_ok());
    for origin in [
        "http://example.test",
        "https://name@example.test",
        "https://example.test/p?q=x",
        "https://example.test:0",
    ] {
        assert!(model::normalize_origin(origin).is_err());
    }
}

#[test]
fn vault_round_trip_authenticates_password_metadata_and_payload() {
    let (_temp, store) = store();
    store.init(PASSWORD).unwrap();
    assert!(store.init(PASSWORD).is_err());
    let gate = store.gate().unwrap();
    assert!(store.gate().is_err());
    let envelope = store.read().unwrap();
    assert!(envelope.key_from_password("an incorrect password").is_err());
    let key = envelope.key_from_password(PASSWORD).unwrap();
    let mut data = envelope.open(&key).unwrap();
    data.credentials.insert("github".into(), http());
    store.save(&envelope, &key, &data).unwrap();
    let first = fs::read(store.file()).unwrap();
    store.save(&envelope, &key, &data).unwrap();
    let second = fs::read(store.file()).unwrap();
    assert_ne!(first, second);
    assert!(
        !second
            .windows(TOKEN.len())
            .any(|bytes| bytes == TOKEN.as_bytes())
    );
    assert!(
        !second
            .windows(PASSWORD.len())
            .any(|bytes| bytes == PASSWORD.as_bytes())
    );
    let restored = store.read().unwrap().open(&key).unwrap();
    let Provider::Http {
        auth: HttpAuth::Bearer { token },
        ..
    } = &restored.credentials["github"].provider
    else {
        panic!("wrong credential type")
    };
    assert_eq!(token.read(), TOKEN);
    for index in [0, 12, 38, 69, 110, second.len() - 1] {
        let mut changed = second.clone();
        changed[index] ^= 1;
        fs::write(store.file(), changed).unwrap();
        assert!(
            store
                .read()
                .and_then(|envelope| envelope.open(&key))
                .is_err()
        );
    }
    drop(gate);
    assert!(store.gate().is_ok());
}

#[test]
fn protected_storage_rejects_bad_modes_and_symlinks() {
    let (temp, store) = store();
    store.init(PASSWORD).unwrap();
    let outside = temp.path().join("other");
    fs::rename(store.file(), &outside).unwrap();
    std::os::unix::fs::symlink(&outside, store.file()).unwrap();
    assert!(store.read().is_err());
    fs::remove_file(store.file()).unwrap();
    fs::rename(outside, store.file()).unwrap();
    fs::set_permissions(store.file(), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.read().is_err());
    assert!(crate::platform::socket_path(Path::new("relative"), "control.sock").is_err());
}

#[test]
fn audit_contains_only_configured_metadata() {
    let (_temp, store) = store();
    crate::platform::owner_directory(&store.directory, false, true).unwrap();
    audit::record(
        &store.directory,
        123,
        "execution",
        Some("github"),
        "completed",
    )
    .unwrap();
    audit::record(
        &store.directory,
        123,
        "execution",
        Some("/untrusted?arg=synthetic"),
        "denied",
    )
    .unwrap();
    let records = audit::read(&store.directory, 2).unwrap();
    assert_eq!(records[0].alias.as_deref(), Some("github"));
    assert_eq!(records[1].alias, None);
    assert_eq!(records[1].uid, 123);
    assert_eq!(
        audit::read(&store.directory, 1).unwrap()[0].outcome,
        "denied"
    );
    assert_eq!(
        fs::metadata(store.directory.join("audit.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn frame_rejects_oversize_unknown_fields_and_truncation() {
    let (mut writer, mut reader) = tokio::io::duplex(128);
    writer
        .write_u32((protocol::MAX_REQUEST + 1) as u32)
        .await
        .unwrap();
    assert!(
        protocol::read::<Request>(&mut reader, protocol::MAX_REQUEST)
            .await
            .is_err()
    );
    let (mut writer, mut reader) = tokio::io::duplex(128);
    protocol::write(
        &mut writer,
        &serde_json::json!({"type":"status", "secret":"discard"}),
        128,
    )
    .await
    .unwrap();
    assert!(
        protocol::read::<Request>(&mut reader, protocol::MAX_REQUEST)
            .await
            .is_err()
    );
    let (mut writer, mut reader) = tokio::io::duplex(128);
    writer.write_u32(12).await.unwrap();
    writer.write_all(b"{}").await.unwrap();
    drop(writer);
    assert!(
        protocol::read::<Request>(&mut reader, protocol::MAX_REQUEST)
            .await
            .is_err()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn protected_directory_rejects_allow_acl() {
    let (_temp, store) = store();
    fs::create_dir(&store.directory).unwrap();
    fs::set_permissions(&store.directory, fs::Permissions::from_mode(0o700)).unwrap();
    let status = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone allow list,search"])
        .arg(&store.directory)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(crate::platform::owner_directory(&store.directory, false, false).is_err());
}
