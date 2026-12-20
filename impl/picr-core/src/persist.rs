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
//!   peer key bytes  UTF-8
//!   level           u8
//!   binding         u8 (0 or 1)
//!   last_refreshed  u64le
//!   suite tag       u8 (0 absent, 1 present)
//!   suite           u16le, only when the tag is 1
//! ```
//!
//! Keys are written in lexicographic order. Loading validates the whole
//! snapshot before constructing the returned store, so a rejected file
//! cannot leave a half-restored store behind.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pin::{ConfigError, Pin, PinPolicy, PinStore, Time};
use crate::suite::MAX_PQ_LEVEL;

const MAGIC: &[u8; 8] = b"PICRPINS";
const TAG_NO_SUITE: u8 = 0;
const TAG_SUITE: u8 = 1;
const MIN_RECORD_LEN: usize = 8 + 1 + 1 + 8 + 1;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Version of the binary pin-store snapshot format written by this crate.
pub const PIN_SNAPSHOT_VERSION: u32 = 1;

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
    /// The snapshot is truncated, malformed, or contains a record the
    /// pin store itself could never have produced.
    Corrupt {
        /// Path that was loaded.
        path: PathBuf,
        /// Validation failure.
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
            Self::Corrupt { .. } | Self::UnsupportedVersion { .. } => None,
        }
    }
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
            return Err(ValidationError::Corrupt("snapshot truncated"));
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

fn encode_snapshot(store: &PinStore<String>) -> Vec<u8> {
    let mut entries: Vec<_> = store.iter().collect();
    entries.sort_by_key(|(left, _)| *left);

    let mut out = Vec::new();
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
    out
}

fn decode_snapshot(
    input: &[u8],
    now: Time,
    capacity: usize,
) -> Result<Vec<(String, Pin)>, ValidationError> {
    let mut reader = Reader { input, offset: 0 };
    let magic = reader.take(MAGIC.len())?;
    if magic != MAGIC {
        return Err(ValidationError::Corrupt("bad snapshot magic"));
    }
    let version = reader.u32()?;
    if version != PIN_SNAPSHOT_VERSION {
        return Err(ValidationError::UnsupportedVersion(version));
    }
    let count = reader.u64()?;
    if count > capacity as u64 {
        return Err(ValidationError::Corrupt(
            "record count exceeds pin-store capacity",
        ));
    }
    // Every record carries at least its key length, level, binding,
    // timestamp, and suite tag. This bound keeps a corrupt count from
    // sizing a large allocation before the input itself is checked.
    if count > (input.len() / MIN_RECORD_LEN) as u64 {
        return Err(ValidationError::Corrupt(
            "record count exceeds snapshot size",
        ));
    }

    let mut records = BTreeMap::new();
    for _ in 0..count {
        let key_len = reader.u64()?;
        if key_len > reader.remaining() as u64 {
            return Err(ValidationError::Corrupt("peer key truncated"));
        }
        let key_len = usize::try_from(key_len)
            .map_err(|_| ValidationError::Corrupt("peer key length is too large"))?;
        let key_bytes = reader.take(key_len)?;
        let peer = String::from_utf8(key_bytes.to_vec())
            .map_err(|_| ValidationError::Corrupt("peer key is not valid UTF-8"))?;

        let level = reader.u8()?;
        let binding = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ValidationError::Corrupt("binding flag is not boolean")),
        };
        let last_refreshed = reader.u64()?;
        let last_suite = match reader.u8()? {
            TAG_NO_SUITE => None,
            TAG_SUITE => Some(reader.u16()?),
            _ => return Err(ValidationError::Corrupt("suite tag is invalid")),
        };
        if level > MAX_PQ_LEVEL {
            return Err(ValidationError::Corrupt("pin level is above the maximum"));
        }
        if level == 0 && !binding {
            return Err(ValidationError::Corrupt("pin carries no evidence"));
        }
        if last_refreshed > now {
            return Err(ValidationError::Corrupt("pin is refreshed in the future"));
        }

        let pin = Pin {
            level,
            binding,
            last_refreshed,
            last_suite,
        };
        if records.insert(peer, pin).is_some() {
            return Err(ValidationError::Corrupt("peer key is duplicated"));
        }
    }
    if reader.remaining() != 0 {
        return Err(ValidationError::Corrupt("trailing bytes after snapshot"));
    }
    Ok(records.into_iter().collect())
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
        match OpenOptions::new().write(true).create_new(true).open(&path) {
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

fn write_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if target.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pin snapshot path has no file name",
        ));
    }
    let parent = parent_dir(target);
    let (mut file, temp) = create_temp_file(target)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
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

impl PinStore<String> {
    /// Atomically save all learned records to `path`.
    ///
    /// Static pins are operator configuration and are not part of the
    /// learned-pin snapshot. The write first goes to a unique temporary
    /// file in the target directory, is flushed and fsynced, and is then
    /// renamed over `path`. A failure before or during the rename removes
    /// the temporary file and leaves any prior snapshot untouched.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        write_atomic(path.as_ref(), &encode_snapshot(self))
    }

    /// Load a learned-pin snapshot from `path` into a fresh store.
    ///
    /// The complete file is validated before the store is constructed, so
    /// corrupt, truncated, malformed, wrong-version, over-capacity, or
    /// impossible records reject the load without producing a partially
    /// restored store. A missing file returns
    /// [`PinStoreLoadError::NotFound`]. `now` is the host clock value used
    /// by [`PinStore::restore`] validation: records refreshed after `now`
    /// are rejected. Static pins are configuration and are not restored.
    pub fn load_from_file(
        path: impl AsRef<Path>,
        policy: PinPolicy,
        now: Time,
    ) -> Result<Self, PinStoreLoadError> {
        policy
            .validate()
            .map_err(PinStoreLoadError::InvalidPolicy)?;
        let path = path.as_ref();
        let input = match fs::read(path) {
            Ok(input) => input,
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                return Err(PinStoreLoadError::NotFound {
                    path: path.to_path_buf(),
                    source,
                });
            }
            Err(source) => {
                return Err(PinStoreLoadError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let records = decode_snapshot(&input, now, policy.capacity).map_err(|err| match err {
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
            let restored = store.restore(peer, pin, now);
            debug_assert!(restored, "validated snapshot record was rejected");
        }
        Ok(store)
    }
}
