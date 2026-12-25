//! File-backed pin-store snapshots.
//!
//! The snapshot format is a small deterministic binary encoding shared
//! with the Go port:
//!
//! ```text
//! magic             8 bytes: "PICRPINS"
//! format version    u32le, currently 1
//! record count      u64le
//! repeated records:
//!   peer key length u64le
//!   peer key bytes  UTF-8, at most 1024 bytes
//!   level           u8
//!   binding         u8 (0 or 1)
//!   last_refreshed  u64le
//!   suite tag       u8 (0 absent, 1 present)
//!   suite           u16le, only when the tag is 1
//! crc32             u32le, IEEE CRC-32 over every preceding byte
//! ```
//!
//! Keys are written in strictly ascending UTF-8 byte order. Loading checks
//! the checksum before parsing, then validates the whole snapshot before
//! constructing the returned store, so a rejected file cannot leave a
//! half-restored store behind.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::pin::{ConfigError, Pin, PinPolicy, PinStore, Time};
use crate::suite::MAX_PQ_LEVEL;

const MAGIC: &[u8; 8] = b"PICRPINS";
const TAG_NO_SUITE: u8 = 0;
const TAG_SUITE: u8 = 1;
const HEADER_LEN: usize = 8 + 4 + 8;
const CRC_LEN: usize = 4;
const MIN_RECORD_LEN: usize = 8 + 1 + 1 + 8 + 1;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Identity of one snapshot content: its length and CRC-32 trailer. The
/// zero value belongs to no snapshot and replaces whatever is at the path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinSnapshotStamp {
    size: u64,
    checksum: u32,
}

impl PinSnapshotStamp {
    fn of(data: &[u8]) -> Self {
        let checksum_start = data.len() - CRC_LEN;
        Self {
            size: data.len() as u64,
            checksum: u32::from_le_bytes(
                data[checksum_start..]
                    .try_into()
                    .expect("the checksum trailer is four bytes"),
            ),
        }
    }
}

/// Version of the binary pin-store snapshot format written by this crate.
pub const PIN_SNAPSHOT_VERSION: u32 = 1;
/// Maximum accepted snapshot file size: 64 MiB.
pub const MAX_PIN_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum accepted UTF-8 peer-key length.
pub const MAX_PIN_SNAPSHOT_KEY_BYTES: u64 = 1024;

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = crc32_table();

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Error returned when a pin store cannot be encoded as a loadable snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinStoreEncodeError {
    /// A peer key exceeds [`MAX_PIN_SNAPSHOT_KEY_BYTES`].
    KeyTooLong {
        /// UTF-8 byte length of the offending key.
        len: usize,
    },
    /// The encoded snapshot exceeds [`MAX_PIN_SNAPSHOT_BYTES`].
    TooLarge {
        /// Encoded snapshot size in bytes.
        size: usize,
    },
}

impl std::fmt::Display for PinStoreEncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyTooLong { len } => write!(
                f,
                "key_too_long: peer key is {len} bytes, above the {MAX_PIN_SNAPSHOT_KEY_BYTES} byte cap"
            ),
            Self::TooLarge { size } => write!(
                f,
                "too_large: encoded pin snapshot is {size} bytes, above the {MAX_PIN_SNAPSHOT_BYTES} byte cap"
            ),
        }
    }
}

impl std::error::Error for PinStoreEncodeError {}

/// Error returned when a pin-store snapshot cannot be loaded.
#[derive(Debug)]
#[non_exhaustive]
pub enum PinStoreLoadError {
    /// The snapshot path does not exist.
    NotFound {
        /// Path that was loaded.
        path: PathBuf,
        /// Underlying filesystem error.
        source: io::Error,
    },
    /// Reading the snapshot failed.
    Io {
        /// Path that was loaded.
        path: PathBuf,
        /// Underlying filesystem error.
        source: io::Error,
    },
    /// The snapshot path resolves to something other than a regular file.
    NotRegularFile {
        /// Path that was loaded.
        path: PathBuf,
    },
    /// The snapshot file exceeds [`MAX_PIN_SNAPSHOT_BYTES`].
    TooLarge {
        /// Path that was loaded.
        path: PathBuf,
        /// Size observed through the open file handle.
        size: u64,
    },
    /// The snapshot is truncated, malformed, fails its checksum, or
    /// contains a record the pin store itself could never have produced.
    Corrupt {
        /// Path that was loaded.
        path: PathBuf,
        /// Stable validation failure kind.
        reason: &'static str,
    },
    /// The snapshot uses a format version this implementation does not
    /// understand.
    UnsupportedVersion {
        /// Path that was loaded.
        path: PathBuf,
        /// Version found in the file.
        version: u32,
    },
    /// The caller supplied an invalid pin policy.
    InvalidPolicy(ConfigError),
}

impl std::fmt::Display for PinStoreLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound { path, .. } => write!(f, "pin snapshot {} not found", path.display()),
            Self::Io { path, .. } => write!(f, "could not read pin snapshot {}", path.display()),
            Self::NotRegularFile { path } => {
                write!(f, "pin snapshot {} is not a regular file", path.display())
            }
            Self::TooLarge { path, size } => write!(
                f,
                "pin snapshot {} is {size} bytes, above the {} byte cap",
                path.display(),
                MAX_PIN_SNAPSHOT_BYTES
            ),
            Self::Corrupt { path, reason } => {
                write!(f, "pin snapshot {} is corrupt: {reason}", path.display())
            }
            Self::UnsupportedVersion { path, version } => write!(
                f,
                "pin snapshot {} uses unsupported format version {version}",
                path.display()
            ),
            Self::InvalidPolicy(err) => write!(f, "invalid pin policy: {err}"),
        }
    }
}

impl std::error::Error for PinStoreLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotFound { source, .. } | Self::Io { source, .. } => Some(source),
            Self::InvalidPolicy(err) => Some(err),
            Self::NotRegularFile { .. }
            | Self::TooLarge { .. }
            | Self::Corrupt { .. }
            | Self::UnsupportedVersion { .. } => None,
        }
    }
}

/// Result metadata for a pin-store snapshot load.
#[non_exhaustive]
pub struct PinStoreLoadReport {
    /// The freshly constructed pin store.
    pub store: PinStore<String>,
    /// Number of records with a `last_refreshed` after the supplied `now`.
    /// They are kept as stored. A count above zero means that this clock or
    /// the clock of the host that wrote the file was wrong.
    pub future_records: usize,
}

enum ValidationError {
    Corrupt(&'static str),
    UnsupportedVersion(u32),
}

struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.input.len() - self.offset
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ValidationError> {
        if self.remaining() < len {
            return Err(ValidationError::Corrupt("truncated"));
        }
        let out = &self.input[self.offset..self.offset + len];
        self.offset += len;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, ValidationError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ValidationError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }

    fn u32(&mut self) -> Result<u32, ValidationError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, ValidationError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("eight bytes"),
        ))
    }
}

fn encode_entries(entries: &[(&String, &Pin)]) -> Result<Vec<u8>, PinStoreEncodeError> {
    // Size the wire representation before allocating it. Keep the exact
    // length for TooLarge even if the input exceeds the cap by many records.
    let mut size = HEADER_LEN + CRC_LEN;
    for (peer, pin) in entries {
        if peer.len() as u64 > MAX_PIN_SNAPSHOT_KEY_BYTES {
            return Err(PinStoreEncodeError::KeyTooLong { len: peer.len() });
        }
        size = size.saturating_add(
            MIN_RECORD_LEN + peer.len() + if pin.last_suite.is_some() { 2 } else { 0 },
        );
    }
    if size as u64 > MAX_PIN_SNAPSHOT_BYTES {
        return Err(PinStoreEncodeError::TooLarge { size });
    }
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|(left, _)| *left);
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&PIN_SNAPSHOT_VERSION.to_le_bytes());
    out.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
    for (peer, pin) in sorted {
        out.extend_from_slice(&(peer.len() as u64).to_le_bytes());
        out.extend_from_slice(peer.as_bytes());
        out.push(pin.level);
        out.push(u8::from(pin.binding));
        out.extend_from_slice(&pin.last_refreshed.to_le_bytes());
        match pin.last_suite {
            Some(suite) => {
                out.push(TAG_SUITE);
                out.extend_from_slice(&suite.to_le_bytes());
            }
            None => out.push(TAG_NO_SUITE),
        }
    }
    let checksum = crc32(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    debug_assert_eq!(out.len(), size);
    Ok(out)
}

fn encode_snapshot(store: &PinStore<String>) -> Result<Vec<u8>, PinStoreEncodeError> {
    let entries: Vec<_> = store.iter().collect();
    encode_entries(&entries)
}

fn decode_snapshot_body(
    input: &[u8],
    capacity: usize,
) -> Result<Vec<(String, Pin)>, ValidationError> {
    let mut reader = Reader { input, offset: 0 };
    let magic = reader.take(MAGIC.len())?;
    if magic != MAGIC {
        return Err(ValidationError::Corrupt("bad_magic"));
    }
    let version = reader.u32()?;
    if version != PIN_SNAPSHOT_VERSION {
        return Err(ValidationError::UnsupportedVersion(version));
    }
    let count = reader.u64()?;
    // Every record carries at least its key length, level, binding,
    // timestamp, and suite tag. This bound keeps a corrupt count from
    // sizing a large allocation before the input itself is checked.
    if count > (reader.remaining() / MIN_RECORD_LEN) as u64 {
        return Err(ValidationError::Corrupt("count_over_remaining"));
    }
    if count > capacity as u64 {
        return Err(ValidationError::Corrupt("count_over_capacity"));
    }

    let mut records = Vec::new();
    let mut previous_key: Option<&[u8]> = None;
    for _ in 0..count {
        let key_len = reader.u64()?;
        if key_len > MAX_PIN_SNAPSHOT_KEY_BYTES {
            return Err(ValidationError::Corrupt("key_too_long"));
        }
        if key_len > reader.remaining() as u64 {
            return Err(ValidationError::Corrupt("truncated"));
        }
        let key_len =
            usize::try_from(key_len).map_err(|_| ValidationError::Corrupt("key_too_long"))?;
        let key_bytes = reader.take(key_len)?;
        if previous_key.is_some_and(|previous| key_bytes <= previous) {
            return Err(ValidationError::Corrupt("unsorted"));
        }
        previous_key = Some(key_bytes);
        let peer = String::from_utf8(key_bytes.to_vec())
            .map_err(|_| ValidationError::Corrupt("invalid_utf8"))?;

        let level = reader.u8()?;
        let binding = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ValidationError::Corrupt("binding_not_boolean")),
        };
        let last_refreshed = reader.u64()?;
        let last_suite = match reader.u8()? {
            TAG_NO_SUITE => None,
            TAG_SUITE => Some(reader.u16()?),
            _ => return Err(ValidationError::Corrupt("invalid_suite_tag")),
        };
        if level > MAX_PQ_LEVEL {
            return Err(ValidationError::Corrupt("level_above_maximum"));
        }
        if level == 0 && !binding {
            return Err(ValidationError::Corrupt("no_evidence"));
        }

        records.push((
            peer,
            Pin {
                level,
                binding,
                last_refreshed,
                last_suite,
            },
        ));
    }
    if reader.remaining() != 0 {
        return Err(ValidationError::Corrupt("trailing_bytes"));
    }
    Ok(records)
}

fn decode_snapshot(input: &[u8], capacity: usize) -> Result<Vec<(String, Pin)>, ValidationError> {
    if input.len() < HEADER_LEN + CRC_LEN {
        return Err(ValidationError::Corrupt("truncated"));
    }
    let body_len = input.len() - CRC_LEN;
    let expected = u32::from_le_bytes(
        input[body_len..]
            .try_into()
            .expect("checksum trailer is four bytes"),
    );
    if crc32(&input[..body_len]) != expected {
        return Err(ValidationError::Corrupt("checksum_mismatch"));
    }
    decode_snapshot_body(&input[..body_len], capacity)
}

fn temp_path(target: &Path) -> io::Result<PathBuf> {
    let file_name = target.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pin snapshot path has no file name",
        )
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = OsString::from(".");
    name.push(file_name);
    name.push(format!(".tmp-{}-{nanos}-{counter}", std::process::id()));
    Ok(parent_dir(target).join(name))
}

fn parent_dir(target: &Path) -> &Path {
    target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn create_temp_file(target: &Path) -> io::Result<(File, PathBuf)> {
    for _ in 0..1024 {
        let path = temp_path(target)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        match options.open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique pin snapshot temporary file",
    ))
}

fn write_and_sync(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn snapshot_write_propagates_disk_full() {
    // Use the kernel's no-space device as a write sink only. Never pass a
    // device path to the atomic replacement helper.
    let mut sink = OpenOptions::new().write(true).open("/dev/full").unwrap();
    let err = write_and_sync(&mut sink, b"PICRPINS").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::StorageFull);
}

// File::drop discards delayed write errors. POSIX can report them at
// close even when the preceding sync succeeded.
#[cfg(unix)]
fn close_snapshot(file: File) -> io::Result<()> {
    use std::ffi::c_int;
    use std::os::fd::IntoRawFd;

    unsafe extern "C" {
        fn close(fd: c_int) -> c_int;
    }

    let fd = file.into_raw_fd();
    // SAFETY: into_raw_fd transfers ownership of this open descriptor.
    // Close it exactly once. Even on EINTR, retrying could close a reused fd.
    if unsafe { close(fd) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn close_snapshot(file: File) -> io::Result<()> {
    drop(file);
    Ok(())
}

/// Error returned when records cannot be saved as a pin snapshot.
#[derive(Debug)]
#[non_exhaustive]
pub enum PinStoreSaveError {
    /// The snapshot at the path no longer has the content represented by the
    /// supplied stamp. Nothing was overwritten.
    Changed {
        /// Path that was saved.
        path: PathBuf,
    },
    /// The path exists, and [`create_pin_file`] does not replace anything.
    AlreadyExists {
        /// Path that was to be created.
        path: PathBuf,
    },
    /// A record is not one a pin store could have produced.
    InvalidRecord {
        /// Path that was saved.
        path: PathBuf,
        /// Stable validation failure kind.
        reason: &'static str,
    },
    /// The encoded snapshot exceeds [`MAX_PIN_SNAPSHOT_BYTES`].
    TooLarge {
        /// Path that was saved.
        path: PathBuf,
        /// Encoded snapshot size in bytes.
        size: usize,
    },
    /// A filesystem operation failed.
    Io {
        /// Path that was saved.
        path: PathBuf,
        /// Underlying filesystem error.
        source: io::Error,
    },
}

impl std::fmt::Display for PinStoreSaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed { path } => write!(
                f,
                "pin snapshot {} was changed by another program, so it was not overwritten",
                path.display()
            ),
            Self::AlreadyExists { path } => write!(
                f,
                "pin snapshot {} exists already, so it was not overwritten",
                path.display()
            ),
            Self::InvalidRecord { path, reason } => {
                write!(f, "cannot save pin snapshot {}: {reason}", path.display())
            }
            Self::TooLarge { path, size } => write!(
                f,
                "pin snapshot {} is {size} bytes, above the {} byte cap",
                path.display(),
                MAX_PIN_SNAPSHOT_BYTES
            ),
            Self::Io { path, .. } => write!(f, "could not save pin snapshot {}", path.display()),
        }
    }
}

impl std::error::Error for PinStoreSaveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct SaveCheckError(PinStoreSaveError);

impl std::fmt::Display for SaveCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for SaveCheckError {}

fn save_check_io(error: PinStoreSaveError) -> io::Error {
    match error {
        PinStoreSaveError::Io { source, .. } => source,
        error => io::Error::other(SaveCheckError(error)),
    }
}

fn is_save_check(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<SaveCheckError>())
}

fn save_write_error(path: &Path, error: io::Error) -> PinStoreSaveError {
    if is_save_check(&error) {
        let inner = error
            .into_inner()
            .expect("checked above")
            .downcast::<SaveCheckError>()
            .expect("checked above");
        return inner.0;
    }
    PinStoreSaveError::Io {
        path: path.to_path_buf(),
        source: error,
    }
}

/// Tells the versions of a file apart by their size and time. Unlike the stamp,
/// this needs no right to read the file.
fn file_version(path: &Path) -> Option<(u64, SystemTime)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.len(), metadata.modified().ok()?))
}

/// Replace `target` with `temp` unless `check` fails. Windows refuses that
/// while another program has one of the two files open, and a virus scanner may
/// open every new file for a moment. So there this tries again for about a
/// second. It stops when `target` has changed by then, because another save can
/// have put newer pins there.
fn rename_snapshot(
    temp: &Path,
    target: &Path,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let before = file_version(target);
    let mut pause = Duration::from_millis(10);
    loop {
        let Err(error) = check().and_then(|()| fs::rename(temp, target)) else {
            return Ok(());
        };
        if !cfg!(windows) || is_save_check(&error) || pause > Duration::from_secs(1) {
            return Err(error);
        }
        thread::sleep(pause);
        if file_version(target) != before {
            check()?;
            return Err(error);
        }
        pause *= 2;
    }
}

fn write_atomic(
    target: &Path,
    bytes: &[u8],
    close_file: impl FnOnce(File) -> io::Result<()>,
    before_rename: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    if target.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pin snapshot path has no file name",
        ));
    }
    let parent = parent_dir(target);
    let (mut file, temp) = create_temp_file(target)?;
    let result = (|| {
        // Creation mode is filtered by umask, which can also mask owner bits.
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        write_and_sync(&mut file, bytes)?;
        close_file(file)?;
        rename_snapshot(&temp, target, before_rename)?;
        // Best-effort directory durability. Some platforms cannot open
        // or fsync a directory with this API; the rename remains atomic.
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
#[test]
fn late_close_failure_preserves_prior_file_and_removes_temporary() {
    let dir = temp_path(&std::env::temp_dir().join("picr-close")).unwrap();
    fs::create_dir(&dir).unwrap();
    let path = dir.join("pins.bin");
    fs::write(&path, b"previous").unwrap();
    let result = write_atomic(
        &path,
        b"replacement",
        |file| {
            close_snapshot(file)?;
            Err(io::Error::other("delayed close failure"))
        },
        || Ok(()),
    );
    assert_eq!(result.unwrap_err().to_string(), "delayed close failure");
    assert_eq!(fs::read(&path).unwrap(), b"previous");
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap(); // Must be empty.
}

// A virus scanner may open every new file for a moment. Windows does not let
// anybody rename or replace the file then.
#[test]
fn a_save_waits_for_a_virus_scanner() {
    let dir = temp_path(&std::env::temp_dir().join("picr-scanner")).unwrap();
    fs::create_dir(&dir).unwrap();
    let path = dir.join("pins.bin");
    for scan_the_target in [true, false] {
        fs::write(&path, b"previous").unwrap();
        let mut checks = 0;
        let check = || {
            checks += 1;
            if checks == 1 {
                let scanned = fs::read_dir(&dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|name| (*name == path) == scan_the_target)
                    .unwrap();
                let mut options = OpenOptions::new();
                options.read(true);
                // Others may read and write the file, but not rename it.
                #[cfg(windows)]
                std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 3);
                let file = options.open(scanned).unwrap();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(100));
                    drop(file);
                });
            }
            Ok(())
        };
        write_atomic(&path, b"replacement", close_snapshot, check).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        // There the first try fails, and every try has a check of its own.
        assert!(!cfg!(windows) || checks > 1, "{checks} checks");
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap(); // Must be empty.
}

// Another program can let nobody read the file while it has it open. The stamp
// cannot be compared then.
#[test]
fn a_save_waits_for_a_file_that_nobody_may_read() {
    let dir = temp_path(&std::env::temp_dir().join("picr-unread")).unwrap();
    fs::create_dir(&dir).unwrap();
    let path = dir.join("pins.bin");
    let stamp = save_pins(&path, &BTreeMap::new(), None).unwrap();
    #[cfg(windows)]
    {
        let mut options = OpenOptions::new();
        options.read(true);
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
        let file = options.open(&path).unwrap();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(file);
        });
    }
    save_pins(&path, &BTreeMap::new(), Some(stamp)).unwrap();
    // Elsewhere the first failed check before the rename ends the save.
    let mut checks = 0;
    let check = || {
        checks += 1;
        if checks < 4 {
            return Err(io::Error::other("in use"));
        }
        Ok(())
    };
    let result = write_atomic(&path, b"replacement", close_snapshot, check);
    assert_eq!(result.is_ok(), cfg!(windows), "{result:?}");
    assert_eq!(checks, if cfg!(windows) { 4 } else { 1 });
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap(); // Must be empty.
}

// While a save waits, another one can put newer pins into the file.
#[test]
fn a_save_that_waits_keeps_newer_pins() {
    let dir = temp_path(&std::env::temp_dir().join("picr-newer")).unwrap();
    fs::create_dir(&dir).unwrap();
    let path = dir.join("pins.bin");
    let pin = Pin {
        level: 3,
        binding: false,
        last_refreshed: 1,
        last_suite: None,
    };
    let newer = BTreeMap::from([("peer".to_string(), pin)]);
    for with_stamp in [true, false] {
        let stamp = save_pins(&path, &BTreeMap::new(), None).unwrap();
        let last = if with_stamp { Some(stamp) } else { None };
        let older = fs::read(&path).unwrap();
        let mut other = None;
        let check = || {
            if other.is_none() {
                let scanned = fs::read_dir(&dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|name| *name != path)
                    .unwrap();
                let mut options = OpenOptions::new();
                options.read(true);
                #[cfg(windows)]
                std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 3);
                let file = options.open(scanned).unwrap();
                let (path, newer) = (path.clone(), newer.clone());
                other = Some(thread::spawn(move || {
                    thread::sleep(Duration::from_millis(20));
                    save_pins(path, &newer, None).unwrap();
                    drop(file);
                }));
            }
            check_snapshot_stamp(&path, last.unwrap_or_default()).map_err(save_check_io)
        };
        let result = write_atomic(&path, &older, close_snapshot, check);
        other.unwrap().join().unwrap();
        assert_eq!(result.is_err(), cfg!(windows), "{result:?}");
        if let Err(error) = result {
            assert_eq!(is_save_check(&error), with_stamp, "{error}");
        }
        assert_eq!(load_pins(&path, 10).unwrap().0, newer);
    }
    fs::remove_file(path).unwrap();
    // Windows cannot remove a temporary file that is still open.
    fs::remove_dir_all(dir).unwrap();
}

// The check right before the rename finds a file that another save has just
// replaced. That is not a failed write.
#[test]
fn a_change_right_before_the_rename_is_reported_as_one() {
    let dir = temp_path(&std::env::temp_dir().join("picr-changed")).unwrap();
    fs::create_dir(&dir).unwrap();
    let path = dir.join("pins.bin");
    fs::write(&path, b"newer").unwrap();
    let error = write_atomic(&path, b"older", close_snapshot, || {
        let path = path.clone();
        Err(save_check_io(PinStoreSaveError::Changed { path }))
    })
    .unwrap_err();
    let error = save_write_error(&path, error);
    assert!(
        matches!(&error, PinStoreSaveError::Changed { path: named } if *named == path),
        "{error:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"newer");
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap(); // Must be empty.
}

#[test]
fn bare_file_name_stages_in_working_directory() {
    assert_eq!(parent_dir(Path::new("pins.bin")), Path::new("."));
    let temp = temp_path(Path::new("pins.bin")).unwrap();
    assert_eq!(temp.parent(), Some(Path::new(".")));
}

#[test]
fn failed_stat_stops_before_open() {
    // Opening "." would produce a different error on any platform.
    let result = read_regular_file(Path::new("."), |_| Err(io::Error::other("stat failed")));
    assert!(matches!(result, Err(PinStoreLoadError::Io { source, .. })
        if source.to_string() == "stat failed"));
}

fn read_regular_file(
    path: &Path,
    stat: impl FnOnce(&Path) -> io::Result<fs::Metadata>,
) -> Result<Vec<u8>, PinStoreLoadError> {
    let path_error = |source: io::Error| match source.kind() {
        io::ErrorKind::NotFound => PinStoreLoadError::NotFound {
            path: path.to_path_buf(),
            source,
        },
        _ => PinStoreLoadError::Io {
            path: path.to_path_buf(),
            source,
        },
    };
    // Opening a FIFO can block before the handle check. If stat fails we
    // cannot rule out a FIFO, so propagate that error without opening.
    if !stat(path).map_err(path_error)?.is_file() {
        return Err(PinStoreLoadError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let mut file = File::open(path).map_err(path_error)?;
    let metadata = file.metadata().map_err(|source| PinStoreLoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.file_type().is_file() {
        return Err(PinStoreLoadError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    if metadata.len() > MAX_PIN_SNAPSHOT_BYTES {
        return Err(PinStoreLoadError::TooLarge {
            path: path.to_path_buf(),
            size: metadata.len(),
        });
    }
    let mut input = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_PIN_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut input)
        .map_err(|source| PinStoreLoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if input.len() as u64 > MAX_PIN_SNAPSHOT_BYTES {
        return Err(PinStoreLoadError::TooLarge {
            path: path.to_path_buf(),
            size: input.len() as u64,
        });
    }
    Ok(input)
}

fn check_snapshot_stamp(path: &Path, last: PinSnapshotStamp) -> Result<(), PinStoreSaveError> {
    if last == PinSnapshotStamp::default() {
        return Ok(());
    }
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(PinStoreSaveError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if !metadata.file_type().is_file() || metadata.len() != last.size || last.size < CRC_LEN as u64
    {
        return Err(PinStoreSaveError::Changed {
            path: path.to_path_buf(),
        });
    }
    let mut file = File::open(path).map_err(|source| PinStoreSaveError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.seek(SeekFrom::Start(last.size - CRC_LEN as u64))
        .map_err(|source| PinStoreSaveError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut checksum = [0; CRC_LEN];
    file.read_exact(&mut checksum)
        .map_err(|source| PinStoreSaveError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u32::from_le_bytes(checksum) != last.checksum {
        return Err(PinStoreSaveError::Changed {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn validate_snapshot_pin(path: &Path, pin: &Pin) -> Result<(), PinStoreSaveError> {
    let reason = if pin.level > MAX_PQ_LEVEL {
        Some("level_above_maximum")
    } else if pin.level == 0 && !pin.binding {
        Some("no_evidence")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Err(PinStoreSaveError::InvalidRecord {
            path: path.to_path_buf(),
            reason,
        });
    }
    Ok(())
}

/// Create an empty pin file with mode 0600.
///
/// Call it once, in the step that creates the identity key of the host, and
/// not at every start: a host whose file got lost must not go on as if it had
/// never met a peer.
///
/// It fails with [`PinStoreSaveError::AlreadyExists`] when `path` exists, also
/// as a link that leads nowhere, and never replaces anything. When it fails
/// half way, it removes what it made.
pub fn create_pin_file(path: impl AsRef<Path>) -> Result<(), PinStoreSaveError> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    match options.open(path) {
        Ok(file) => drop(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(PinStoreSaveError::AlreadyExists {
                path: path.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(PinStoreSaveError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    // The path is ours now. save_pins replaces the file as a whole and syncs
    // the directory.
    let saved = save_pins(path, &BTreeMap::new(), None);
    if saved.is_err() {
        let _ = fs::remove_file(path);
    }
    saved.map(|_| ())
}

/// Write records to `path` in the same atomic snapshot format as
/// [`PinStore::save_to_file`], for hosts and tools that have records but no
/// store. Records that no store could have are rejected.
///
/// `last` protects the work of other programs. Pass the stamp returned by
/// [`load_pins`] or the previous `save_pins` call. If the file has another
/// content now, nothing is written and the error is
/// [`PinStoreSaveError::Changed`]. A missing file is written again. `None`
/// replaces whatever is there. The new stamp is returned on success.
pub fn save_pins(
    path: impl AsRef<Path>,
    pins: &BTreeMap<String, Pin>,
    last: Option<PinSnapshotStamp>,
) -> Result<PinSnapshotStamp, PinStoreSaveError> {
    let path = path.as_ref();
    for pin in pins.values() {
        validate_snapshot_pin(path, pin)?;
    }
    let entries: Vec<_> = pins.iter().collect();
    let encoded = encode_entries(&entries).map_err(|error| match error {
        PinStoreEncodeError::KeyTooLong { .. } => PinStoreSaveError::InvalidRecord {
            path: path.to_path_buf(),
            reason: "key_too_long",
        },
        PinStoreEncodeError::TooLarge { size } => PinStoreSaveError::TooLarge {
            path: path.to_path_buf(),
            size,
        },
    })?;
    let last = last.unwrap_or_default();
    // The check before the rename decides about any other error, which can be
    // gone by then.
    if let Err(error @ PinStoreSaveError::Changed { .. }) = check_snapshot_stamp(path, last) {
        return Err(error);
    }
    let check_path = path.to_path_buf();
    let result = write_atomic(path, &encoded, close_snapshot, || {
        check_snapshot_stamp(&check_path, last).map_err(save_check_io)
    });
    result.map_err(|error| save_write_error(path, error))?;
    Ok(PinSnapshotStamp::of(&encoded))
}

/// Read the records of the snapshot at `path`. More than `capacity` records
/// are an error. The returned stamp is for [`save_pins`].
pub fn load_pins(
    path: impl AsRef<Path>,
    capacity: usize,
) -> Result<(BTreeMap<String, Pin>, PinSnapshotStamp), PinStoreLoadError> {
    if capacity == 0 {
        return Err(PinStoreLoadError::InvalidPolicy(ConfigError::ZeroCapacity));
    }
    let path = path.as_ref();
    let input = read_regular_file(path, |p| fs::metadata(p))?;
    let records = decode_snapshot(&input, capacity).map_err(|err| match err {
        ValidationError::Corrupt(reason) => PinStoreLoadError::Corrupt {
            path: path.to_path_buf(),
            reason,
        },
        ValidationError::UnsupportedVersion(version) => PinStoreLoadError::UnsupportedVersion {
            path: path.to_path_buf(),
            version,
        },
    })?;
    Ok((records.into_iter().collect(), PinSnapshotStamp::of(&input)))
}

impl PinStore<String> {
    /// Atomically save all learned records to `path`.
    ///
    /// Static pins are operator configuration and are not part of the
    /// learned-pin snapshot. The write first goes to a unique temporary
    /// file in the target directory, is flushed and fsynced, and is then
    /// renamed over `path`. On Unix the temporary file is created mode
    /// 0600, so the renamed snapshot is owner-only even if it replaces an
    /// older file with a wider mode. A failure before or during the rename
    /// leaves any prior snapshot untouched and attempts to remove the
    /// temporary file. Unix also checks the close result before renaming.
    /// Elsewhere, the standard library does not expose a close result.
    /// Parent directory sync after replacement is best effort.
    ///
    /// Encoding fails instead of writing a file this implementation could
    /// not load when a peer key exceeds [`MAX_PIN_SNAPSHOT_KEY_BYTES`] or the encoded
    /// snapshot exceeds [`MAX_PIN_SNAPSHOT_BYTES`].
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let encoded = encode_snapshot(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        write_atomic(path.as_ref(), &encoded, close_snapshot, || Ok(()))
    }

    /// Load a learned-pin snapshot from `path` into a fresh store.
    ///
    /// The checksum is verified before the complete file is parsed and
    /// validated, so corrupt, truncated, malformed, wrong-version,
    /// over-capacity, unsorted, or impossible records reject the load
    /// without producing a partially restored store. Every timestamp is
    /// kept as stored, also when it is ahead of the host's clock. A missing
    /// file returns [`PinStoreLoadError::NotFound`]. Static pins are
    /// configuration and are not restored.
    pub fn load_from_file(
        path: impl AsRef<Path>,
        policy: PinPolicy,
    ) -> Result<Self, PinStoreLoadError> {
        policy
            .validate()
            .map_err(PinStoreLoadError::InvalidPolicy)?;
        let path = path.as_ref();
        let input = read_regular_file(path, |p| fs::metadata(p))?;
        let records = decode_snapshot(&input, policy.capacity).map_err(|err| match err {
            ValidationError::Corrupt(reason) => PinStoreLoadError::Corrupt {
                path: path.to_path_buf(),
                reason,
            },
            ValidationError::UnsupportedVersion(version) => PinStoreLoadError::UnsupportedVersion {
                path: path.to_path_buf(),
                version,
            },
        })?;
        let mut store = PinStore::new(policy).map_err(PinStoreLoadError::InvalidPolicy)?;
        for (peer, pin) in records {
            let restored = store.restore(peer, pin);
            debug_assert!(restored, "validated snapshot record was rejected");
        }
        Ok(store)
    }

    /// Load a snapshot like [`PinStore::load_from_file`] and count the
    /// records dated after `now`, see [`PinStoreLoadReport::future_records`].
    pub fn load_from_file_with_report(
        path: impl AsRef<Path>,
        policy: PinPolicy,
        now: Time,
    ) -> Result<PinStoreLoadReport, PinStoreLoadError> {
        let store = Self::load_from_file(path, policy)?;
        let future_records = store
            .iter()
            .filter(|(_, pin)| pin.last_refreshed > now)
            .count();
        Ok(PinStoreLoadReport {
            store,
            future_records,
        })
    }
}
