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

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// Version of the binary pin-store snapshot format written by this crate.
pub const PIN_SNAPSHOT_VERSION: u32 = 1;
/// Maximum accepted snapshot file size: 64 MiB.
pub const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum accepted UTF-8 peer-key length.
pub const MAX_KEY_BYTES: u64 = 1024;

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
pub enum PinStoreEncodeError {
    /// A peer key exceeds [`MAX_KEY_BYTES`].
    KeyTooLong {
        /// UTF-8 byte length of the offending key.
        len: usize,
    },
    /// The encoded snapshot exceeds [`MAX_SNAPSHOT_BYTES`].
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
                "key_too_long: peer key is {len} bytes, above the {MAX_KEY_BYTES} byte cap"
            ),
            Self::TooLarge { size } => write!(
                f,
                "too_large: encoded pin snapshot is {size} bytes, above the {MAX_SNAPSHOT_BYTES} byte cap"
            ),
        }
    }
}

impl std::error::Error for PinStoreEncodeError {}

/// Error returned when a pin-store snapshot cannot be loaded.
#[derive(Debug)]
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
    /// The snapshot file exceeds [`MAX_SNAPSHOT_BYTES`].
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
                MAX_SNAPSHOT_BYTES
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
pub struct PinStoreLoadReport {
    /// The freshly constructed pin store.
    pub store: PinStore<String>,
    /// Number of records whose future `last_refreshed` timestamps were
    /// clamped to the supplied `now` value.
    pub clamped_records: usize,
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

fn encode_snapshot(store: &PinStore<String>) -> Result<Vec<u8>, PinStoreEncodeError> {
    // Size the wire representation before allocating it. Keep the exact
    // length for TooLarge even if the store exceeds the cap by many records.
    let mut size = HEADER_LEN + CRC_LEN;
    for (peer, pin) in store.iter() {
        if peer.len() as u64 > MAX_KEY_BYTES {
            return Err(PinStoreEncodeError::KeyTooLong { len: peer.len() });
        }
        size = size.saturating_add(
            MIN_RECORD_LEN + peer.len() + if pin.last_suite.is_some() { 2 } else { 0 },
        );
    }
    if size as u64 > MAX_SNAPSHOT_BYTES {
        return Err(PinStoreEncodeError::TooLarge { size });
    }
    let mut entries: Vec<_> = store.iter().collect();
    entries.sort_by_key(|(left, _)| *left);
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&PIN_SNAPSHOT_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (peer, pin) in entries {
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

fn decode_snapshot_body(
    input: &[u8],
    now: Time,
    capacity: usize,
) -> Result<(Vec<(String, Pin)>, usize), ValidationError> {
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
    let mut clamped_records = 0usize;
    for _ in 0..count {
        let key_len = reader.u64()?;
        if key_len > MAX_KEY_BYTES {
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
        let mut last_refreshed = reader.u64()?;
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
        if last_refreshed > now {
            last_refreshed = now;
            clamped_records += 1;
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
    Ok((records, clamped_records))
}

fn decode_snapshot(
    input: &[u8],
    now: Time,
    capacity: usize,
) -> Result<(Vec<(String, Pin)>, usize), ValidationError> {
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
    decode_snapshot_body(&input[..body_len], now, capacity)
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

fn write_atomic(
    target: &Path,
    bytes: &[u8],
    close_file: impl FnOnce(File) -> io::Result<()>,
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
        fs::rename(&temp, target)?;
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
    let result = write_atomic(&path, b"replacement", |file| {
        close_snapshot(file)?;
        Err(io::Error::other("delayed close failure"))
    });
    assert_eq!(result.unwrap_err().to_string(), "delayed close failure");
    assert_eq!(fs::read(&path).unwrap(), b"previous");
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
    if metadata.len() > MAX_SNAPSHOT_BYTES {
        return Err(PinStoreLoadError::TooLarge {
            path: path.to_path_buf(),
            size: metadata.len(),
        });
    }
    let mut input = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut input)
        .map_err(|source| PinStoreLoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if input.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(PinStoreLoadError::TooLarge {
            path: path.to_path_buf(),
            size: input.len() as u64,
        });
    }
    Ok(input)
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
    /// not load when a peer key exceeds [`MAX_KEY_BYTES`] or the encoded
    /// snapshot exceeds [`MAX_SNAPSHOT_BYTES`].
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let encoded = encode_snapshot(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        write_atomic(path.as_ref(), &encoded, close_snapshot)
    }

    /// Load a learned-pin snapshot from `path` into a fresh store.
    ///
    /// This is the convenience form of [`PinStore::load_from_file_with_report`]
    /// that discards load metadata.
    pub fn load_from_file(
        path: impl AsRef<Path>,
        policy: PinPolicy,
        now: Time,
    ) -> Result<Self, PinStoreLoadError> {
        Ok(Self::load_from_file_with_report(path, policy, now)?.store)
    }

    /// Load a learned-pin snapshot from `path` into a fresh store and
    /// return validation metadata.
    ///
    /// The checksum is verified before the complete file is parsed and
    /// validated, so corrupt, truncated, malformed, wrong-version,
    /// over-capacity, unsorted, or impossible records reject the load
    /// without producing a partially restored store. Records with
    /// `last_refreshed` after `now` are clamped to `now`; the number of
    /// clamped records is returned in [`PinStoreLoadReport::clamped_records`].
    /// A missing file returns [`PinStoreLoadError::NotFound`]. Static pins
    /// are configuration and are not restored.
    pub fn load_from_file_with_report(
        path: impl AsRef<Path>,
        policy: PinPolicy,
        now: Time,
    ) -> Result<PinStoreLoadReport, PinStoreLoadError> {
        policy
            .validate()
            .map_err(PinStoreLoadError::InvalidPolicy)?;
        let path = path.as_ref();
        let input = read_regular_file(path, |p| fs::metadata(p))?;
        let (records, clamped_records) =
            decode_snapshot(&input, now, policy.capacity).map_err(|err| match err {
                ValidationError::Corrupt(reason) => PinStoreLoadError::Corrupt {
                    path: path.to_path_buf(),
                    reason,
                },
                ValidationError::UnsupportedVersion(version) => {
                    PinStoreLoadError::UnsupportedVersion {
                        path: path.to_path_buf(),
                        version,
                    }
                }
            })?;
        let mut store = PinStore::new(policy).map_err(PinStoreLoadError::InvalidPolicy)?;
        for (peer, pin) in records {
            let restored = store.restore(peer, pin, now);
            debug_assert!(restored, "validated snapshot record was rejected");
        }
        Ok(PinStoreLoadReport {
            store,
            clamped_records,
        })
    }
}
