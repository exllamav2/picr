use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use picr_core::{
    ConfigError, MAX_PQ_LEVEL, Pin, PinPolicy, PinStore, PinStoreEncodeError, PinStoreLoadError,
    PinStoreSaveError, create_pin_file, group, load_pins, save_pins,
};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        for attempt in 0..100 {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "picr-core-persist-test-{}-{nanos}-{counter}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return TestDir(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test directory: {err}"),
            }
        }
        panic!("could not allocate test directory")
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn policy(capacity: usize) -> PinPolicy {
    PinPolicy {
        capacity,
        ..PinPolicy::default()
    }
}

fn seed_store(refreshed_a: u64, refreshed_b: u64) -> PinStore<String> {
    let mut store = PinStore::new(policy(10)).unwrap();
    assert!(store.restore(
        "peer-a".to_string(),
        Pin {
            level: 3,
            binding: true,
            last_refreshed: refreshed_a,
            last_suite: Some(group::X25519_MLKEM768),
        },
    ));
    assert!(store.restore(
        "peer-b".to_string(),
        Pin {
            level: 1,
            binding: false,
            last_refreshed: refreshed_b,
            last_suite: None,
        },
    ));
    store
}

fn pin_map(store: &PinStore<String>) -> BTreeMap<String, Pin> {
    store
        .iter()
        .map(|(peer, pin)| (peer.clone(), *pin))
        .collect()
}

fn assert_no_temp_files(dir: &Path) {
    let names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|name| !name.contains(".tmp-")),
        "leftover temporary files in {names:?}"
    );
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    !crc
}

fn replace_crc(bytes: &mut [u8]) {
    let body_len = bytes.len() - 4;
    let checksum = crc32(&bytes[..body_len]);
    bytes[body_len..].copy_from_slice(&checksum.to_le_bytes());
}

type CorruptionCase = (&'static str, Box<dyn Fn(&mut [u8])>);

fn load_error(path: &Path, capacity: usize) -> PinStoreLoadError {
    match PinStore::<String>::load_from_file(path, policy(capacity)) {
        Ok(_) => panic!("snapshot unexpectedly loaded"),
        Err(err) => err,
    }
}

#[test]
fn records_round_trip_with_stamps_and_detect_a_changed_file() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let first = pin_map(&seed_store(100, 90));

    let first_stamp = save_pins(&path, &first, None).unwrap();
    let (loaded, loaded_stamp) = load_pins(&path, 10).unwrap();
    assert_eq!(loaded, first);
    assert_eq!(loaded_stamp, first_stamp);
    let first_bytes = fs::read(&path).unwrap();

    let mut replacement = BTreeMap::new();
    replacement.insert(
        "replacement".to_string(),
        Pin {
            level: 3,
            binding: false,
            last_refreshed: 80,
            last_suite: Some(group::X25519_MLKEM768),
        },
    );
    save_pins(&path, &replacement, None).unwrap();

    let mut second = first.clone();
    second.insert(
        "peer-c".to_string(),
        Pin {
            level: 1,
            binding: false,
            last_refreshed: 70,
            last_suite: None,
        },
    );
    let error = save_pins(&path, &second, Some(first_stamp)).unwrap_err();
    assert!(
        matches!(error, PinStoreSaveError::Changed { .. }),
        "changed error = {error:?}"
    );
    let (still_replacement, _) = load_pins(&path, 10).unwrap();
    assert_eq!(still_replacement, replacement);

    fs::write(&path, &first_bytes).unwrap();
    let second_stamp = save_pins(&path, &second, Some(first_stamp)).unwrap();
    let (loaded_second, loaded_second_stamp) = load_pins(&path, 10).unwrap();
    assert_eq!(loaded_second, second);
    assert_eq!(loaded_second_stamp, second_stamp);
    assert_no_temp_files(dir.path());
}

// Only a missing file may be written again. A file that cannot be looked at
// can hold newer pins.
#[cfg(unix)]
#[test]
fn a_save_with_a_stamp_keeps_what_it_cannot_look_at() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let pins = pin_map(&seed_store(100, 90));
    let stamp = save_pins(&path, &pins, None).unwrap();
    fs::remove_file(&path).unwrap();
    // A link to itself: every look at it fails, but a rename could replace it.
    std::os::unix::fs::symlink(&path, &path).unwrap();
    let error = save_pins(&path, &pins, Some(stamp)).unwrap_err();
    assert!(matches!(error, PinStoreSaveError::Io { .. }), "{error:?}");
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_no_temp_files(dir.path());
}

#[test]
fn create_makes_an_empty_file_and_replaces_nothing() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    create_pin_file(&path).unwrap();
    assert!(load_pins(&path, 1).unwrap().0.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    seed_store(100, 90).save_to_file(&path).unwrap();
    let before = fs::read(&path).unwrap();
    let error = create_pin_file(&path).unwrap_err();
    assert!(
        matches!(&error, PinStoreSaveError::AlreadyExists { path: named } if *named == path),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "pin snapshot {} exists already, so it was not overwritten",
            path.display()
        )
    );
    assert_eq!(fs::read(&path).unwrap(), before);

    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_file as symlink;
    let gone = dir.path().join("gone");
    let link = dir.path().join("link");
    symlink(&gone, &link).unwrap();
    let error = create_pin_file(&link).unwrap_err();
    assert!(
        matches!(error, PinStoreSaveError::AlreadyExists { .. }),
        "{error:?}"
    );
    assert_eq!(fs::read_link(&link).unwrap(), gone);
    assert!(!gone.exists());
    assert_no_temp_files(dir.path());
}

#[test]
fn a_failed_create_leaves_nothing_behind() {
    let dir = TestDir::new();
    let missing = dir.path().join("missing").join("pins.bin");
    let error = create_pin_file(&missing).unwrap_err();
    assert!(
        matches!(&error, PinStoreSaveError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::NotFound),
        "{error:?}"
    );

    // A name can have 255 bytes. That is enough for the file, but not for the
    // temporary file next to it, so the create fails half way.
    let path = dir.path().join("p".repeat(250));
    let error = create_pin_file(&path).unwrap_err();
    assert!(matches!(error, PinStoreSaveError::Io { .. }), "{error:?}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn only_one_of_many_creators_succeeds() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let creators: Vec<_> = (0..16)
        .map(|_| {
            let path = path.clone();
            thread::spawn(move || create_pin_file(path))
        })
        .collect();
    let mut created = 0;
    for creator in creators {
        match creator.join().unwrap() {
            Ok(()) => created += 1,
            Err(PinStoreSaveError::AlreadyExists { .. }) => {}
            Err(error) => panic!("{error:?}"),
        }
    }
    assert_eq!(created, 1);
    assert!(load_pins(&path, 1).unwrap().0.is_empty());
}

#[test]
fn save_with_an_old_stamp_recreates_a_missing_file() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let pins = pin_map(&seed_store(100, 90));
    let stamp = save_pins(&path, &pins, None).unwrap();

    fs::remove_file(&path).unwrap();
    let new_stamp = save_pins(&path, &pins, Some(stamp)).unwrap();
    let (loaded, loaded_stamp) = load_pins(&path, 10).unwrap();
    assert_eq!(loaded, pins);
    assert_eq!(loaded_stamp, new_stamp);
}

#[test]
fn save_rejects_records_no_store_could_have() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let pins = |level, binding| {
        let pin = Pin {
            level,
            binding,
            last_refreshed: 1,
            last_suite: None,
        };
        BTreeMap::from([("peer".to_string(), pin)])
    };
    for (pins, expected) in [
        (pins(0, false), "no_evidence"),
        (pins(MAX_PQ_LEVEL + 1, true), "level_above_maximum"),
    ] {
        match save_pins(&path, &pins, None).unwrap_err() {
            PinStoreSaveError::InvalidRecord { reason, .. } => assert_eq!(reason, expected),
            error => panic!("{error:?}"),
        }
    }
    assert!(!path.exists());

    for (level, binding) in [(MAX_PQ_LEVEL, false), (0, true)] {
        let pins = pins(level, binding);
        save_pins(&path, &pins, None).unwrap();
        assert_eq!(load_pins(&path, 1).unwrap().0, pins);
    }
}

#[test]
fn file_snapshot_round_trip() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let store = seed_store(100, 90);

    store.save_to_file(&path).unwrap();
    let loaded = PinStore::<String>::load_from_file(&path, policy(10)).unwrap();

    assert_eq!(pin_map(&loaded), pin_map(&store));
    assert_no_temp_files(dir.path());
}

#[test]
fn missing_file_is_distinct() {
    let dir = TestDir::new();
    let path = dir.path().join("missing.bin");

    match load_error(&path, 10) {
        PinStoreLoadError::NotFound { path: got, .. } => assert_eq!(got, path),
        other => panic!("missing file error = {other:?}"),
    }
}

#[test]
fn corrupt_truncated_and_malformed_snapshots_are_rejected() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    seed_store(100, 90).save_to_file(&path).unwrap();
    let valid = fs::read(&path).unwrap();

    fs::write(&path, b"not a pin snapshot").unwrap();
    assert!(matches!(
        load_error(&path, 10),
        PinStoreLoadError::Corrupt { .. }
    ));

    for len in 0..valid.len() {
        fs::write(&path, &valid[..len]).unwrap();
        assert!(
            matches!(load_error(&path, 10), PinStoreLoadError::Corrupt { .. }),
            "truncated length {len} was accepted"
        );
    }

    let mut unchecked = valid.clone();
    unchecked[34] ^= 1;
    fs::write(&path, &unchecked).unwrap();
    assert!(matches!(
        load_error(&path, 10),
        PinStoreLoadError::Corrupt {
            reason: "checksum_mismatch",
            ..
        }
    ));

    let cases: Vec<CorruptionCase> = vec![
        ("bad_magic", Box::new(|bytes| bytes[0] ^= 1)),
        ("invalid_utf8", Box::new(|bytes| bytes[28] = 0xff)),
        ("binding_not_boolean", Box::new(|bytes| bytes[35] = 2)),
        ("invalid_suite_tag", Box::new(|bytes| bytes[44] = 9)),
        ("level_above_maximum", Box::new(|bytes| bytes[34] = 6)),
    ];
    for (expected, corrupt) in cases {
        let mut bytes = valid.clone();
        corrupt(&mut bytes);
        replace_crc(&mut bytes);
        fs::write(&path, bytes).unwrap();
        match load_error(&path, 10) {
            PinStoreLoadError::Corrupt { reason, .. } => assert_eq!(reason, expected),
            other => panic!("expected {expected}, got {other:?}"),
        }
    }

    let mut trailing = valid.clone();
    trailing.insert(trailing.len() - 4, 0);
    replace_crc(&mut trailing);
    fs::write(&path, trailing).unwrap();
    assert!(matches!(
        load_error(&path, 10),
        PinStoreLoadError::Corrupt {
            reason: "trailing_bytes",
            ..
        }
    ));

    fs::write(&path, &valid).unwrap();
    assert!(matches!(
        load_error(&path, 1),
        PinStoreLoadError::Corrupt {
            reason: "count_over_capacity",
            ..
        }
    ));
}

#[test]
fn wrong_snapshot_version_is_rejected() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    seed_store(100, 90).save_to_file(&path).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[8..12].copy_from_slice(&99u32.to_le_bytes());
    replace_crc(&mut bytes);
    fs::write(&path, bytes).unwrap();

    match load_error(&path, 10) {
        PinStoreLoadError::UnsupportedVersion { version, .. } => assert_eq!(version, 99),
        other => panic!("wrong-version error = {other:?}"),
    }
}

/// Runs `action` while every save to `path` fails: on Unix its directory is
/// read-only, and on Windows another program has the file open.
fn while_saves_fail<T>(path: &Path, action: impl FnOnce() -> T) -> T {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = path.parent().unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
        let result = action();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        result
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 1;
        let _reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .unwrap();
        action()
    }
}

#[test]
fn failed_save_preserves_existing_snapshot_and_cleans_temp_file() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    seed_store(100, 90).save_to_file(&path).unwrap();
    let before = fs::read(&path).unwrap();

    let result = while_saves_fail(&path, || seed_store(150, 140).save_to_file(&path));

    let error = result.unwrap_err();
    assert!(
        cfg!(windows) || error.kind() == std::io::ErrorKind::PermissionDenied,
        "{error}"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_no_temp_files(dir.path());
}

#[test]
fn failed_rename_cleans_temp_file() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("occupied"), b"keep").unwrap();

    assert!(seed_store(100, 90).save_to_file(&path).is_err());
    assert!(path.is_dir());
    assert_no_temp_files(dir.path());
}

#[test]
fn successful_overwrite_replaces_snapshot() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    seed_store(100, 90).save_to_file(&path).unwrap();
    let newer = seed_store(150, 140);
    newer.save_to_file(&path).unwrap();

    let loaded = PinStore::<String>::load_from_file(&path, policy(10)).unwrap();
    assert_eq!(pin_map(&loaded), pin_map(&newer));
    assert_no_temp_files(dir.path());
}

#[cfg(unix)]
#[test]
fn snapshot_file_is_created_owner_only_and_overwrite_replaces_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    seed_store(100, 90).save_to_file(&path).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o644);
    fs::set_permissions(&path, permissions).unwrap();
    seed_store(150, 140).save_to_file(&path).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn non_regular_snapshot_file_is_rejected_before_reading() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    fs::create_dir(&path).unwrap();

    match load_error(&path, 10) {
        PinStoreLoadError::NotRegularFile { path: got } => assert_eq!(got, path),
        other => panic!("non-regular-file error = {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn fifo_snapshot_path_is_rejected_without_blocking() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let status = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("run mkfifo");
    assert!(status.success());

    let (sender, receiver) = std::sync::mpsc::channel();
    let target = path.clone();
    thread::spawn(move || sender.send(load_error(&target, 10)));
    match receiver
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("loading a FIFO must not block")
    {
        PinStoreLoadError::NotRegularFile { path: got } => assert_eq!(got, path),
        other => panic!("FIFO error = {other:?}"),
    }
}

#[test]
fn oversize_snapshot_file_is_rejected_from_open_handle_metadata() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let file = fs::File::create(&path).unwrap();
    file.set_len(picr_core::MAX_PIN_SNAPSHOT_BYTES + 1).unwrap();
    drop(file);

    match load_error(&path, 10) {
        PinStoreLoadError::TooLarge { size, .. } => {
            assert_eq!(size, picr_core::MAX_PIN_SNAPSHOT_BYTES + 1)
        }
        other => panic!("too-large error = {other:?}"),
    }
}

#[test]
fn snapshot_size_limit_includes_checksum_and_allows_exact_fit() {
    use picr_core::{MAX_PIN_SNAPSHOT_BYTES, MAX_PIN_SNAPSHOT_KEY_BYTES, PinStoreEncodeError};

    // PICRPINS v1 has a 20-byte header, 4-byte CRC and 19 bytes per
    // record before the key and optional suite. Fill the last key to fit.
    let budget = (MAX_PIN_SNAPSHOT_BYTES - 24) as usize;
    let width = MAX_PIN_SNAPSHOT_KEY_BYTES as usize;
    let full = budget / (width + 19);
    let tail = "z".repeat(budget % (width + 19) - 19);
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let pin = Pin {
        level: 3,
        binding: false,
        last_refreshed: 100,
        last_suite: None,
    };
    let mut store = PinStore::new(policy(full + 1)).unwrap();
    for i in 0..full {
        assert!(store.restore(format!("{i:0width$}"), pin));
    }
    assert!(store.restore(tail.clone(), pin));
    store.save_to_file(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), MAX_PIN_SNAPSHOT_BYTES);

    // Adding the suite fits the body, but puts the CRC two bytes over.
    let larger = Pin {
        last_suite: Some(group::X25519_MLKEM768),
        ..pin
    };
    assert!(store.restore(tail.clone(), larger));
    let err = store.save_to_file(&path).unwrap_err();
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<PinStoreEncodeError>()),
        Some(&PinStoreEncodeError::TooLarge {
            size: MAX_PIN_SNAPSHOT_BYTES as usize + 2
        })
    );
    drop(store);
    let loaded = PinStore::load_from_file(&path, policy(full + 1)).unwrap();
    assert_eq!(loaded.len(), full + 1);
    assert_eq!(loaded.pin(&tail, 100), Some(pin));
}

#[test]
fn overlong_key_is_rejected_on_encode() {
    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let mut store = PinStore::new(policy(10)).unwrap();
    assert!(store.restore(
        "x".repeat(picr_core::MAX_PIN_SNAPSHOT_KEY_BYTES as usize + 1),
        Pin {
            level: 1,
            binding: false,
            last_refreshed: 100,
            last_suite: None,
        },
    ));

    let err = store.save_to_file(&path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(matches!(
        err.get_ref()
            .and_then(|source| source.downcast_ref::<picr_core::PinStoreEncodeError>()),
        Some(picr_core::PinStoreEncodeError::KeyTooLong { .. })
    ));
    assert!(!path.exists());
}

/// Windows does not let anybody replace a file that is open, or open a file
/// that is being replaced. There this repeats `action` until it works.
fn patiently<T>(action: impl Fn() -> std::io::Result<T>) -> T {
    let start = std::time::Instant::now();
    loop {
        match action() {
            Ok(value) => return value,
            Err(error)
                if cfg!(windows)
                    && error.raw_os_error().is_some()
                    && start.elapsed().as_secs() < 30 =>
            {
                thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
fn concurrent_save_and_load_reads_complete_snapshots() {
    let dir = TestDir::new();
    let path = Arc::new(dir.path().join("pins.bin"));
    let first = Arc::new(seed_store(100, 90));
    let second = Arc::new(seed_store(150, 140));
    first.save_to_file(path.as_ref()).unwrap();
    let first_pins = pin_map(&first);
    let second_pins = pin_map(&second);
    let done = Arc::new(AtomicBool::new(false));

    // Hold one writer between saves until the reader has verified a file.
    let (read, wait) = std::sync::mpsc::channel();
    let mut wait = Some(wait);
    let mut writers = Vec::new();
    for index in 0..4 {
        let wait = wait.take();
        let path = Arc::clone(&path);
        let first = Arc::clone(&first);
        let second = Arc::clone(&second);
        writers.push(thread::spawn(move || {
            for round in 0..20 {
                let store = if (index + round) % 2 == 0 {
                    &first
                } else {
                    &second
                };
                patiently(|| store.save_to_file(path.as_ref()));
                if round == 0
                    && let Some(rx) = &wait
                {
                    rx.recv().unwrap();
                }
            }
        }));
    }

    let reader = {
        let path = Arc::clone(&path);
        let done = Arc::clone(&done);
        thread::spawn(move || {
            let mut reads = 0;
            while !done.load(Ordering::Acquire) {
                let loaded = patiently(|| {
                    PinStore::<String>::load_from_file(path.as_ref(), policy(10)).map_err(|error| {
                        match error {
                            PinStoreLoadError::Io { source, .. }
                            | PinStoreLoadError::NotFound { source, .. } => source,
                            other => panic!("{other}"),
                        }
                    })
                });
                let pins = pin_map(&loaded);
                assert!(
                    pins == first_pins || pins == second_pins,
                    "reader observed a torn snapshot"
                );
                reads += 1;
                if reads == 1 {
                    read.send(()).unwrap();
                }
                if cfg!(windows) {
                    // Let the writers have the file.
                    thread::sleep(std::time::Duration::from_millis(2));
                }
            }
            reads
        })
    };

    for writer in writers {
        writer.join().unwrap();
    }
    done.store(true, Ordering::Release);
    assert!(reader.join().unwrap() > 0);

    let loaded = PinStore::<String>::load_from_file(path.as_ref(), policy(10)).unwrap();
    assert!(pin_map(&loaded) == pin_map(&first) || pin_map(&loaded) == pin_map(&second));
    assert_no_temp_files(dir.path());
}

#[test]
fn serialized_observe_and_save_share_one_capacity_slot() {
    use picr_core::{AuthenticatedPeer, EventKind, Session, SuiteRegistry, Verdict};
    use std::sync::{Barrier, Mutex};

    let dir = TestDir::new();
    let path = dir.path().join("pins.bin");
    let config = PinPolicy {
        max_age: 10,
        ..policy(2)
    };
    let mut store = PinStore::new(config.clone()).unwrap();
    for (peer, pin) in seed_store(9, 0).iter() {
        assert!(store.restore(peer.clone(), *pin));
    }

    // Host serialization covers both the cross-peer purge and the save.
    let store = Mutex::new(store);
    let ready = Barrier::new(2);
    let reg = SuiteRegistry::standard();
    let observe = |name: &str| {
        let peer = AuthenticatedPeer::authenticate_with(&name.to_owned(), |_| true).unwrap();
        ready.wait();
        let mut locked = store.lock().unwrap();
        let out = locked.observe(&peer, &Session::unbound(10, Some(group::MLKEM1024)), &reg);
        assert_eq!(out.verdict, Verdict::Accept);
        locked.save_to_file(&path).unwrap();
        out.events
    };
    let (left, right) = thread::scope(|scope| {
        let first = scope.spawn(|| observe("left"));
        let second = observe("right");
        (first.join().unwrap(), second)
    });
    let (winner, won, lost) = if left.len() == 2 {
        ("left", left, right)
    } else {
        ("right", right, left)
    };
    assert_eq!(won.len(), 2);
    assert_eq!(won[0].peer, "peer-b");
    assert_eq!(
        won[0].kind,
        EventKind::Expired {
            level: 1,
            binding: false
        }
    );
    assert_eq!(won[1].kind, EventKind::Raised { from: 0, to: 5 });
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].kind, EventKind::StoreFull);

    let saved = PinStore::<String>::load_from_file(&path, config).unwrap();
    let pins = pin_map(&saved);
    assert_eq!(pins, pin_map(&store.into_inner().unwrap()));
    assert_eq!(pins.len(), 2);
    assert_eq!(pins["peer-a"], pin_map(&seed_store(9, 0))["peer-a"]);
    assert_eq!(pins[winner].level, 5);
}

#[test]
fn reload_enforces_future_pin_under_current_policy() {
    use picr_core::{AuthenticatedPeer, Session, SuiteRegistry, Verdict};
    let dir = TestDir::new();
    let path = dir.path().join("pins");
    let name = "peer-a".to_owned();
    let mut original = seed_store(100, 90);
    original.set_static_pin(name.clone(), 5).unwrap();
    assert_eq!(original.required_pq_level(&name, 100), 5);
    original.save_to_file(&path).unwrap();

    let config = PinPolicy {
        max_age: 10,
        ..policy(10)
    };
    let report = PinStore::load_from_file_with_report(path, config, 50).unwrap();
    assert_eq!(report.future_records, 2);
    let mut store = report.store;
    let before = store.pin(&name, 50).unwrap();
    assert_eq!(before.last_refreshed, 100);
    let peer = AuthenticatedPeer::authenticate_with(&name, |_| true).unwrap();
    // The policy's max_age of 10 counts from the stored time, not from 50.
    for time in [50, 109] {
        assert_eq!(store.required_pq_level(&name, time), 3);
        assert!(store.binding_expected(&name, time));
        let session = Session::unbound(time, Some(group::X25519));
        let out = store.observe(&peer, &session, &SuiteRegistry::standard());
        assert_eq!(out.verdict, Verdict::Refuse, "at {time}");
        assert_eq!(store.pin(&name, time), Some(before));
    }
    assert_eq!(store.required_pq_level(&name, 110), 0);
    assert!(!store.binding_expected(&name, 110));
}

/// A board without a battery clock can start in 1970 and get the right time
/// later. Its pins must work before and after, and a save in between must not
/// damage them.
#[test]
fn pins_survive_a_start_in_1970() {
    use picr_core::{AuthenticatedPeer, Session, SuiteRegistry, Verdict};
    const RIGHT: u64 = 1_798_100_000;
    let dir = TestDir::new();
    let path = dir.path().join("pins");
    let name = "peer-a".to_owned();
    let peer = AuthenticatedPeer::authenticate_with(&name, |_| true).unwrap();
    let registry = SuiteRegistry::standard();
    let classical = |store: &mut PinStore<String>, time| {
        let session = Session::unbound(time, Some(group::X25519));
        store.observe(&peer, &session, &registry).verdict
    };
    let hybrid = |store: &mut PinStore<String>, time| {
        let session = Session::unbound(time, Some(group::X25519_MLKEM768));
        store.observe(&peer, &session, &registry).verdict
    };

    let mut store = PinStore::new(policy(10)).unwrap();
    assert_eq!(hybrid(&mut store, RIGHT), Verdict::Accept);
    store.save_to_file(&path).unwrap();

    let mut store = PinStore::load_from_file(&path, policy(10)).unwrap();
    assert_eq!(classical(&mut store, 60), Verdict::Refuse, "in 1970");
    assert_eq!(hybrid(&mut store, 61), Verdict::Accept);
    store.save_to_file(&path).unwrap();
    assert_eq!(
        classical(&mut store, RIGHT + 300),
        Verdict::Refuse,
        "after the time was set"
    );

    let mut store = PinStore::load_from_file(&path, policy(10)).unwrap();
    assert_eq!(
        classical(&mut store, RIGHT + 400),
        Verdict::Refuse,
        "after one more restart"
    );
}

/// The log of a node shows these texts, and `source` leads to the cause.
#[test]
fn the_errors_name_the_file_and_the_cause() {
    let path = PathBuf::from("pins.bin");
    let source = || std::io::Error::other("no luck");
    let errors: [(Box<dyn std::error::Error>, &str, Option<&str>); 14] = [
        (
            Box::new(PinStoreEncodeError::KeyTooLong { len: 5000 }),
            "key_too_long: peer key is 5000 bytes, above the 1024 byte cap",
            None,
        ),
        (
            Box::new(PinStoreEncodeError::TooLarge { size: 67_108_865 }),
            "too_large: encoded pin snapshot is 67108865 bytes, above the 67108864 byte cap",
            None,
        ),
        (
            Box::new(PinStoreLoadError::NotFound {
                path: path.clone(),
                source: source(),
            }),
            "pin snapshot pins.bin not found",
            Some("no luck"),
        ),
        (
            Box::new(PinStoreLoadError::Io {
                path: path.clone(),
                source: source(),
            }),
            "could not read pin snapshot pins.bin",
            Some("no luck"),
        ),
        (
            Box::new(PinStoreLoadError::NotRegularFile { path: path.clone() }),
            "pin snapshot pins.bin is not a regular file",
            None,
        ),
        (
            Box::new(PinStoreLoadError::TooLarge {
                path: path.clone(),
                size: 67_108_865,
            }),
            "pin snapshot pins.bin is 67108865 bytes, above the 67108864 byte cap",
            None,
        ),
        (
            Box::new(PinStoreLoadError::Corrupt {
                path: path.clone(),
                reason: "checksum",
            }),
            "pin snapshot pins.bin is corrupt: checksum",
            None,
        ),
        (
            Box::new(PinStoreLoadError::UnsupportedVersion {
                path: path.clone(),
                version: 7,
            }),
            "pin snapshot pins.bin uses unsupported format version 7",
            None,
        ),
        (
            Box::new(PinStoreLoadError::InvalidPolicy(ConfigError::ZeroCapacity)),
            "invalid pin policy: capacity must be above zero",
            Some("capacity must be above zero"),
        ),
        (
            Box::new(PinStoreSaveError::Changed { path: path.clone() }),
            "pin snapshot pins.bin was changed by another program, so it was not overwritten",
            None,
        ),
        (
            Box::new(PinStoreSaveError::AlreadyExists { path: path.clone() }),
            "pin snapshot pins.bin exists already, so it was not overwritten",
            None,
        ),
        (
            Box::new(PinStoreSaveError::InvalidRecord {
                path: path.clone(),
                reason: "level",
            }),
            "cannot save pin snapshot pins.bin: level",
            None,
        ),
        (
            Box::new(PinStoreSaveError::TooLarge {
                path: path.clone(),
                size: 67_108_865,
            }),
            "pin snapshot pins.bin is 67108865 bytes, above the 67108864 byte cap",
            None,
        ),
        (
            Box::new(PinStoreSaveError::Io {
                path,
                source: source(),
            }),
            "could not save pin snapshot pins.bin",
            Some("no luck"),
        ),
    ];
    for (error, text, cause) in errors {
        assert_eq!(error.to_string(), text);
        let found = error.source().map(ToString::to_string);
        assert_eq!(found.as_deref(), cause, "{text}");
    }
}
