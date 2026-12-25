use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use libp2p::PeerId;
use picr_core::{
    EventKind, Pin, PinPolicy, PinSnapshotStamp, PinStoreLoadError, PinStoreSaveError, Verdict,
    load_pins, save_pins,
};

use super::{Guard, Shared, lock};

// This keeps saving at about 1% of the time: the next save waits this many times
// as long as the last one took, but at most `slow`. A crash in that time loses
// the change.
const SLOW_SAVE_SHARE: u32 = 100;

#[derive(Clone, Copy, Debug)]
pub(super) struct PinFileDelays {
    save: Duration,
    refresh: Duration,
    retry: Duration,
    slow: Duration,
}

impl Default for PinFileDelays {
    fn default() -> Self {
        Self {
            save: Duration::from_secs(1),
            refresh: Duration::from_secs(60 * 60),
            retry: Duration::from_secs(10),
            slow: Duration::from_secs(10),
        }
    }
}

pub(super) struct PinFileShared {
    writer: Arc<PinFileWriter>,
    delays: PinFileDelays,
    changes: u64,
    saved: u64,
    urgent: bool,
    running: bool,
    stopped: bool,
    changed: bool,
    took: Duration,
    last_saved: Option<SystemTime>,
    failed_saves: u64,
    last_error: Option<String>,
}

impl PinFileShared {
    fn new(writer: Arc<PinFileWriter>) -> Self {
        Self {
            writer,
            delays: PinFileDelays::default(),
            changes: 0,
            saved: 0,
            urgent: false,
            running: false,
            stopped: false,
            changed: false,
            took: Duration::ZERO,
            last_saved: None,
            failed_saves: 0,
            last_error: None,
        }
    }
}

pub(super) struct PinFileWriter {
    path: PathBuf,
    saving: Mutex<PinSnapshotStamp>,
    shared: Weak<Mutex<Shared>>,
    control: Mutex<WorkerControl>,
    wake: Condvar,
}

struct WorkerControl {
    exit: bool,
    due: Option<Instant>,
}

impl Drop for PinFileShared {
    fn drop(&mut self) {
        // The worker never holds the shared state while it sleeps. When the
        // last clone of the guard goes away without close, this still lets it
        // end.
        let mut control = self.writer.control.lock().expect("pin file mutex poisoned");
        control.exit = true;
        drop(control);
        self.writer.wake.notify_one();
    }
}

/// Whether the multihash is one of a public key: the whole key if it has at most 42
/// bytes, or else its SHA-256 hash. `PeerId` allows an empty key, and a hash that is
/// too short.
pub(super) fn is_peer_id(peer: &PeerId) -> bool {
    match peer.to_bytes()[..] {
        [0x00, length, ..] => length != 0,
        [0x12, length, ..] => length == 32,
        _ => false,
    }
}

/// Note a pin change that is not in the file yet. `urgent` changes the level,
/// binding or set of pins; a newer time or suite alone is not urgent.
pub(super) fn note_pin_change(shared: &mut Shared, urgent: bool) {
    let Some(file) = shared.pin_file.as_mut() else {
        return;
    };
    file.changes = file.changes.saturating_add(1);
    file.urgent |= urgent;
    plan_save(shared);
}

/// Classify the pin changes made by one accepted session. A refused session
/// changes nothing. Expiry can concern another peer during a capacity purge,
/// so the event kinds are checked before comparing this peer's record.
pub(super) fn note_outcome(
    shared: &mut Shared,
    peer: &PeerId,
    before: Option<Pin>,
    outcome: &picr_core::Outcome<PeerId>,
) {
    if shared.pin_file.is_none() || outcome.verdict == Verdict::Refuse {
        return;
    }
    for event in &outcome.events {
        if matches!(
            event.kind,
            EventKind::Raised { .. } | EventKind::BindingPinned | EventKind::Expired { .. }
        ) {
            note_pin_change(shared, true);
            return;
        }
    }
    let now = shared.last_applied_time;
    let after = shared.store.pin(peer, now);
    let time_suite =
        |pin: Option<Pin>| pin.map_or((0, None), |pin| (pin.last_refreshed, pin.last_suite));
    if time_suite(after) != time_suite(before) {
        note_pin_change(shared, false);
    }
}

// Plan the next save without starting a thread. The one writer thread waits
// on `wake` until this due time. The plan never moves back, so a busy node
// cannot postpone it.
fn plan_save(shared: &mut Shared) {
    let Some(file) = shared.pin_file.as_mut() else {
        return;
    };
    let writer = file.writer.clone();
    let mut control = writer.control.lock().expect("pin file mutex poisoned");
    if file.changes == file.saved || file.running || file.stopped || file.changed {
        control.due = None;
        control.exit |= file.changed;
        drop(control);
        writer.wake.notify_one();
        return;
    }
    let mut delay = file.delays.refresh;
    if file.urgent {
        delay = if file.last_error.is_some() {
            file.delays.retry
        } else {
            file.delays.save
        };
        delay = delay.max((file.took * SLOW_SAVE_SHARE).min(file.delays.slow));
    }
    let due = Instant::now() + delay;
    if control.due.is_some_and(|old| !(due < old)) {
        return;
    }
    control.due = Some(due);
    drop(control);
    writer.wake.notify_one();
}

fn pin_file_worker(writer: Arc<PinFileWriter>) {
    loop {
        {
            let mut control = writer.control.lock().expect("pin file mutex poisoned");
            loop {
                if control.exit {
                    return;
                }
                let now = Instant::now();
                match control.due {
                    Some(due) if !(now < due) => break,
                    Some(due) => {
                        let timeout = due.duration_since(now);
                        let (guard, _) = writer
                            .wake
                            .wait_timeout(control, timeout)
                            .expect("pin file mutex poisoned");
                        control = guard;
                    }
                    None => {
                        control = writer.wake.wait(control).expect("pin file mutex poisoned");
                    }
                }
            }
        }
        let Some(shared) = writer.shared.upgrade() else {
            return;
        };
        let _ = save_pin_file(&shared, &writer, true);
    }
}

/// Error returned by [`Guard::open`].
#[derive(Debug)]
#[non_exhaustive]
pub enum PinFileOpenError {
    /// The path could not be resolved to the real file it names.
    Canonicalize {
        /// Supplied path.
        path: PathBuf,
        /// Underlying filesystem error.
        source: io::Error,
    },
    /// The snapshot itself could not be loaded.
    Load(PinStoreLoadError),
    /// A record key is not the canonical base58 form of a peer ID.
    InvalidPeer {
        /// Real snapshot path.
        path: PathBuf,
        /// Offending key.
        key: String,
    },
    /// A validated record was rejected by the runtime pin store.
    Restore {
        /// Real snapshot path.
        path: PathBuf,
        /// Peer whose record was rejected.
        peer: PeerId,
    },
    /// The automatic save worker could not be started.
    Worker {
        /// Real snapshot path.
        path: PathBuf,
        /// Underlying operating-system error.
        source: io::Error,
    },
}

impl fmt::Display for PinFileOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canonicalize { path, source } if source.kind() == io::ErrorKind::NotFound => {
                write!(
                    f,
                    "picr cannot open the pin file {}: {source}. Create it once with create_pin_file, or restore a backup if this node had one",
                    path.display()
                )
            }
            Self::Canonicalize { path, source } => {
                write!(
                    f,
                    "picr cannot resolve the pin file {}: {source}",
                    path.display()
                )
            }
            Self::Load(error) => write!(
                f,
                "picr cannot open the pin file: {}",
                error_with_sources(error)
            ),
            Self::InvalidPeer { path, key } => write!(
                f,
                "{}: {key:?} is not a peer ID in canonical base58 form",
                path.display()
            ),
            Self::Restore { path, peer } => {
                write!(f, "{}: the pin of {peer} is not possible", path.display())
            }
            Self::Worker { path, source } => {
                write!(
                    f,
                    "{}: cannot start the pin save worker: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for PinFileOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Canonicalize { source, .. } | Self::Worker { source, .. } => Some(source),
            Self::Load(error) => Some(error),
            Self::InvalidPeer { .. } | Self::Restore { .. } => None,
        }
    }
}

/// The state of a guard's pins and pin file.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PinFileStatus {
    /// The real path of the file, or None when this guard has none.
    pub path: Option<PathBuf>,
    /// Pins in memory and the policy capacity.
    pub pins: usize,
    /// Policy capacity.
    pub capacity: usize,
    /// Pins too old to protect at the current guard time.
    pub expired: usize,
    /// Pins dated ahead of the current guard time.
    pub future: usize,
    /// Whether the file lacks a change in memory.
    pub unsaved: bool,
    /// Time of this guard's last successful save.
    pub last_saved: Option<SystemTime>,
    /// Number of failed saves.
    pub failed_saves: u64,
    /// The last save error, cleared by a successful save.
    pub last_error: Option<String>,
}

impl Guard {
    /// Open a guard with the learned pins of `path` and save later changes
    /// to that file. Open it before the node listens or dials. A missing,
    /// damaged or foreign-format file is an error: do not continue with an
    /// empty guard, because every peer would become a first contact.
    pub fn open(path: impl AsRef<Path>, policy: PinPolicy) -> Result<Self, PinFileOpenError> {
        Self::open_inner(path.as_ref(), policy, None)
    }

    /// Open a pin file with a custom clock. The clock must meet spec section
    /// 7.6 across restarts just as it must for in-memory operation.
    pub fn open_with_clock(
        path: impl AsRef<Path>,
        policy: PinPolicy,
        clock: impl Fn() -> picr_core::Time + Send + Sync + 'static,
    ) -> Result<Self, PinFileOpenError> {
        Self::open_inner(path.as_ref(), policy, Some(Arc::new(clock)))
    }

    fn open_inner(
        supplied: &Path,
        policy: PinPolicy,
        clock: Option<Arc<super::Clock>>,
    ) -> Result<Self, PinFileOpenError> {
        let path = fs::canonicalize(supplied).map_err(|source| PinFileOpenError::Canonicalize {
            path: supplied.to_path_buf(),
            source,
        })?;
        let mut guard = Self::new(policy)
            .map_err(|error| PinFileOpenError::Load(PinStoreLoadError::InvalidPolicy(error)))?;
        if let Some(clock) = clock {
            guard.clock = clock;
        }
        let capacity = {
            let shared = lock(&guard.shared);
            shared.store.policy().capacity
        };
        let (pins, stamp) = load_pins(&path, capacity).map_err(PinFileOpenError::Load)?;
        let writer = Arc::new(PinFileWriter {
            path: path.clone(),
            saving: Mutex::new(stamp),
            shared: Arc::downgrade(&guard.shared),
            control: Mutex::new(WorkerControl {
                exit: false,
                due: None,
            }),
            wake: Condvar::new(),
        });
        let now = guard.now();
        let mut future = 0;
        {
            let mut shared = lock(&guard.shared);
            for (key, pin) in pins {
                let peer = PeerId::from_str(&key)
                    .ok()
                    .filter(|peer| peer.to_base58() == key && is_peer_id(peer))
                    .ok_or_else(|| PinFileOpenError::InvalidPeer {
                        path: path.clone(),
                        key: key.clone(),
                    })?;
                if !shared.store.restore(peer, pin) {
                    return Err(PinFileOpenError::Restore { path, peer });
                }
                if pin.last_refreshed > now {
                    future += 1;
                }
            }
            shared.pin_file = Some(PinFileShared::new(writer.clone()));
        }
        let worker_writer = writer.clone();
        thread::Builder::new()
            .name("picr-pin-file".to_owned())
            .spawn(move || pin_file_worker(worker_writer))
            .map_err(|source| PinFileOpenError::Worker {
                path: path.clone(),
                source,
            })?;
        if future != 0 {
            tracing::warn!(path = %path.display(), pins = future, "picr: stored pins are ahead of the clock");
        }
        guard.pin_file_writer = Some(writer);
        Ok(guard)
    }

    /// Save all changes now. Without a pin file this does nothing. After the
    /// file has been changed by something else, this returns `Changed` until
    /// the process restarts, even if the old content is back.
    pub fn flush(&self) -> Result<(), PinStoreSaveError> {
        let Some(writer) = self.pin_file_writer.clone() else {
            return Ok(());
        };
        save_pin_file(&self.shared, &writer, false)
    }

    /// Save all changes and end automatic saves. The guard still judges
    /// sessions after that, but keeps later changes in memory unless `flush`
    /// is called explicitly. If all clones are dropped without `close`, the
    /// save worker ends too; changes that were still waiting are not saved.
    pub fn close(&self) -> Result<(), PinStoreSaveError> {
        let Some(writer) = self.pin_file_writer.clone() else {
            return Ok(());
        };
        {
            let mut shared = lock(&self.shared);
            if let Some(file) = shared.pin_file.as_mut() {
                file.stopped = true;
            }
        }
        {
            let mut control = writer.control.lock().expect("pin file mutex poisoned");
            control.exit = true;
        }
        writer.wake.notify_one();
        save_pin_file(&self.shared, &writer, false)
    }

    /// The current pin-file status. It also works without a pin file. This
    /// inspects every pin, so do not call it for every session.
    pub fn pin_file_status(&self) -> PinFileStatus {
        let sampled = self.now();
        let (now, policy, pins, file_status) = {
            let mut shared = lock(&self.shared);
            let now = shared.apply_time(sampled);
            let policy = shared.store.policy().clone();
            let pins = shared
                .store
                .iter()
                .map(|(peer, pin)| (*peer, *pin))
                .collect::<Vec<_>>();
            let file_status = shared.pin_file.as_ref().map(|file| {
                (
                    file.changes != file.saved,
                    file.last_saved,
                    file.failed_saves,
                    file.last_error.clone(),
                )
            });
            (now, policy, pins, file_status)
        };
        let mut status = PinFileStatus {
            path: self
                .pin_file_writer
                .as_ref()
                .map(|writer| writer.path.clone()),
            pins: pins.len(),
            capacity: policy.capacity,
            expired: 0,
            future: 0,
            unsaved: false,
            last_saved: None,
            failed_saves: 0,
            last_error: None,
        };
        if let Some((unsaved, last_saved, failed_saves, last_error)) = file_status {
            status.unsaved = unsaved;
            status.last_saved = last_saved;
            status.failed_saves = failed_saves;
            status.last_error = last_error;
        }
        for (_, pin) in pins {
            if pin.last_refreshed > now {
                status.future += 1;
            } else if now.saturating_sub(pin.last_refreshed) >= policy.max_age {
                status.expired += 1;
            }
        }
        status
    }
}

// Save the pins if there are unsaved changes. It logs the first failure of a
// series and the end of the series, after it has released all locks. A
// changed file ends the automatic saves, so it always gets a line.
fn save_pin_file(
    shared_arc: &Arc<Mutex<Shared>>,
    writer: &Arc<PinFileWriter>,
    automatic: bool,
) -> Result<(), PinStoreSaveError> {
    // Only one save runs. This lock is always taken before the guard lock.
    let mut stamp = writer.saving.lock().expect("pin file save mutex poisoned");
    let start = Instant::now();
    let (pins, changes, had_error, had_changed) = {
        let mut shared = lock(shared_arc);
        let (changes, had_error, had_changed) = {
            let Some(file) = shared.pin_file.as_mut() else {
                return Ok(());
            };
            if file.changes == file.saved || (automatic && file.stopped) {
                return Ok(());
            }
            if file.changed {
                return Err(PinStoreSaveError::Changed {
                    path: writer.path.clone(),
                });
            }
            (file.changes, file.last_error.is_some(), file.changed)
        };
        let pins = shared
            .store
            .iter()
            .map(|(peer, pin)| (*peer, *pin))
            .collect::<Vec<_>>();
        let file = shared.pin_file.as_mut().expect("checked above");
        file.running = true;
        file.urgent = false;
        (pins, changes, had_error, had_changed)
    };

    writer.control.lock().expect("pin file mutex poisoned").due = None;

    // Handshakes go on while this text form, checksum, write, sync and
    // rename run. The guard lock covered only the copy above.
    let pins = pins
        .into_iter()
        .map(|(peer, pin)| (peer.to_base58(), pin))
        .collect::<BTreeMap<_, _>>();
    let result = save_pins(&writer.path, &pins, Some(*stamp));
    if let Ok(new_stamp) = result {
        *stamp = new_stamp;
    }
    let failed = result.is_err();
    let changed = matches!(result, Err(PinStoreSaveError::Changed { .. }));
    let error_text = result.as_ref().err().map(|error| error_with_sources(error));

    {
        let mut shared = lock(shared_arc);
        if let Some(file) = shared.pin_file.as_mut() {
            file.running = false;
            file.took = start.elapsed();
            file.last_error = error_text.clone();
            if failed {
                file.failed_saves = file.failed_saves.saturating_add(1);
                file.urgent = true;
                file.changed |= changed;
            } else {
                file.saved = changes;
                file.last_saved = Some(SystemTime::now());
            }
            plan_save(&mut shared);
        }
    }
    writer.wake.notify_one();
    drop(stamp);

    if failed && (!had_error || (changed && !had_changed)) {
        if let Some(error) = &error_text {
            tracing::error!(path = %writer.path.display(), error, "picr: saving the pins failed");
        }
    } else if !failed && had_error {
        tracing::warn!(path = %writer.path.display(), "picr: saving the pins works again");
    }
    result.map(|_| ())
}

// The errors of the core name the file, and only their source names the cause.
fn error_with_sources(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(error) = source {
        text.push_str(": ");
        text.push_str(&error.to_string());
        source = error.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use picr_core::{Pin, PinPolicy, Verdict, create_pin_file, load_pins, save_pins};

    use super::*;
    use crate::StreamEvidence;
    use crate::guard::testlog::capture;

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
    const HYBRID_NOISE: &str = "/noise-mlkem768-hfs/0.1.0";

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
                    "picr-libp2p-pinfile-test-{}-{nanos}-{counter}-{attempt}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("create test directory: {error}"),
                }
            }
            panic!("could not allocate a test directory")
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

    struct NoEvidence;
    impl StreamEvidence for NoEvidence {}

    /// How many threads this process has. A new thread sets its name only when it
    /// runs, so a count by name can miss the worker on a busy machine.
    #[cfg(target_os = "linux")]
    fn threads() -> usize {
        fs::read_dir("/proc/self/task").unwrap().count()
    }

    fn set_delays(
        guard: &Guard,
        save: Duration,
        refresh: Duration,
        retry: Duration,
        slow: Duration,
    ) {
        let mut shared = lock(&guard.shared);
        shared.pin_file.as_mut().expect("pin file state").delays = PinFileDelays {
            save,
            refresh,
            retry,
            slow,
        };
    }

    fn fast_delays(guard: &Guard) {
        let short = Duration::from_millis(5);
        set_delays(guard, short, 4 * short, short, short);
    }

    /// The time of the next planned save.
    fn due(guard: &Guard) -> Option<Instant> {
        let writer = guard.pin_file_writer.as_ref().expect("pin file writer");
        writer.control.lock().unwrap().due
    }

    /// Check that `change` plans the next save after `delay`. The plan is
    /// read, not waited for, so a slow machine cannot break the test.
    fn assert_planned(guard: &Guard, delay: Duration, change: impl FnOnce()) {
        let before = Instant::now();
        change();
        let after = Instant::now();
        let due = due(guard).expect("a save is planned");
        assert!(
            due >= before + delay && due <= after + delay,
            "planned after {:?}, not after {delay:?}",
            due.saturating_duration_since(before)
        );
    }

    /// Makes every save to `path` fail until the returned call: on Unix its
    /// directory is read-only, on Windows another program has the file open.
    /// Returns `None` if this user can write anyway. File modes do not stop
    /// root, so the tests that need a failed save cannot run as root.
    fn fail_saves(path: &Path) -> Option<impl FnOnce()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let dir = path.parent().unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
            if fs::write(dir.join("probe"), "").is_ok() {
                eprintln!("skipped: this user ignores file modes");
                return None;
            }
            Some(move || fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap())
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            const FILE_SHARE_READ: u32 = 1;
            let reader = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
                .unwrap();
            Some(move || drop(reader))
        }
    }

    /// What the error of a save says while `fail_saves` is in force. The text
    /// of Windows depends on how the other program has opened the file.
    const DENIED: &str = if cfg!(windows) {
        "os error"
    } else {
        "Permission denied"
    };

    fn wait_saved(guard: &Guard) {
        for _ in 0..5000 {
            if !guard.pin_file_status().unsaved {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("pin file was not saved: {:?}", guard.pin_file_status());
    }

    fn wait_for_the_end_of_the_worker(guard: &Guard) {
        // The guard and its shared state have the writer too.
        let writer = guard.pin_file_writer.as_ref().expect("pin file writer");
        let deadline = Instant::now() + Duration::from_secs(20);
        while Arc::strong_count(writer) > 2 {
            assert!(Instant::now() < deadline, "the worker goes on");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn learn(guard: &Guard, peer: PeerId) {
        let outcome = guard.observe(&peer, HYBRID_NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
    }

    fn open_fast(path: &Path) -> Guard {
        let guard = Guard::open(path, PinPolicy::default()).expect("open pin file");
        fast_delays(&guard);
        guard
    }

    #[test]
    fn automatic_save_restart_reset_close_and_restart() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let peer = PeerId::random();

        let first = open_fast(&path);
        learn(&first, peer);
        wait_saved(&first);
        assert!(!first.pin_file_status().unsaved);
        first.close().unwrap();

        let restarted = open_fast(&path);
        assert_eq!(restarted.pin(&peer).expect("pin survived").level, 3);
        let weak = restarted.observe(&peer, "/noise", &NoEvidence);
        assert_eq!(weak.verdict, Verdict::Refuse);
        assert!(restarted.reset(&peer).is_some());
        restarted.close().unwrap();

        let after_reset = open_fast(&path);
        assert!(after_reset.pin(&peer).is_none());
        let weak = after_reset.observe(&peer, "/noise", &NoEvidence);
        assert_eq!(weak.verdict, Verdict::Accept);
    }

    #[test]
    fn a_refused_session_makes_no_pin_file_change() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        let old = PeerId::random();
        let pin = Pin {
            level: 3,
            binding: true,
            last_refreshed: 0,
            last_suite: None,
        };
        let pins = BTreeMap::from([(old.to_base58(), pin)]);
        save_pins(&path, &pins, None).unwrap();
        let policy = PinPolicy {
            global_min_pq_level: 1,
            max_age: 10,
            ..PinPolicy::default()
        };
        let guard = Guard::open_with_clock(&path, policy, || 1_000).expect("open pin file");
        fast_delays(&guard);
        let refuse = |peer| {
            let outcome = guard.observe(&peer, "/noise", &NoEvidence);
            assert_eq!(outcome.verdict, Verdict::Refuse);
            outcome.events
        };
        refuse(PeerId::random());
        // Only an accepted session removes an expired pin.
        let events = refuse(old);
        assert!(
            events
                .iter()
                .any(|event| matches!(event.kind, EventKind::Expired { .. })),
            "{events:?}"
        );

        thread::sleep(Duration::from_millis(60));
        guard.flush().unwrap();
        let status = guard.pin_file_status();
        assert!(!status.unsaved);
        assert_eq!(status.last_saved, None, "a refused session was saved");
        assert_eq!(load_pins(&path, 100).unwrap().0, pins);
    }

    #[test]
    fn new_pins_are_urgent_and_time_refreshes_can_wait() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let clock = Arc::new(AtomicU64::new(1_000));
        let guard_clock = clock.clone();
        let guard = Guard::open_with_clock(&path, PinPolicy::default(), move || {
            guard_clock.load(Ordering::Relaxed)
        })
        .expect("open pin file");
        let (save, refresh) = (Duration::from_secs(100), Duration::from_secs(3600));
        set_delays(&guard, save, refresh, save, save);

        let peer = PeerId::random();
        assert_planned(&guard, save, || learn(&guard, peer));
        guard.flush().unwrap();
        learn(&guard, peer);
        assert_eq!(due(&guard), None, "nothing is new in the same second");
        let nobody = PeerId::random();
        assert!(guard.reset(&nobody).is_none());
        let impossible = Pin {
            level: 0,
            binding: false,
            last_refreshed: 1_000,
            last_suite: None,
        };
        assert!(!guard.restore_pin(nobody, impossible));
        assert_eq!(due(&guard), None, "the pins are the same as before");

        clock.store(1_100, Ordering::Relaxed);
        assert_planned(&guard, refresh, || learn(&guard, peer));
        assert!(guard.pin_file_status().unsaved);
        assert_planned(&guard, save, || learn(&guard, PeerId::random()));

        // The newer time alone is saved too, only later.
        guard.flush().unwrap();
        fast_delays(&guard);
        clock.store(1_200, Ordering::Relaxed);
        learn(&guard, peer);
        wait_saved(&guard);
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert_eq!(pins[&peer.to_base58()].last_refreshed, 1_200);
    }

    #[test]
    fn a_change_during_a_save_is_saved_after_it() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        let pin = Pin {
            level: 3,
            binding: true,
            last_refreshed: 1,
            last_suite: None,
        };
        let pins = (0..10_000)
            .map(|_| (PeerId::random().to_base58(), pin))
            .collect::<BTreeMap<_, _>>();
        save_pins(&path, &pins, None).unwrap();
        let guard = open_fast(&path);
        let first_new = PeerId::random();
        let during_save = PeerId::random();
        learn(&guard, first_new);

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let (running, saved) = {
                let shared = lock(&guard.shared);
                let file = shared.pin_file.as_ref().unwrap();
                (file.running, file.changes == file.saved)
            };
            if running {
                learn(&guard, during_save);
                break;
            }
            assert!(Instant::now() < deadline, "no save was seen");
            if saved {
                // It was over before a busy machine came back here.
                learn(&guard, PeerId::random());
            }
            thread::yield_now();
        }
        wait_saved(&guard);

        let (pins, _) = load_pins(&path, 20_000).unwrap();
        assert!(pins.contains_key(&first_new.to_base58()));
        assert!(pins.contains_key(&during_save.to_base58()));
    }

    #[test]
    fn later_changes_do_not_postpone_and_a_slow_save_pauses_the_next() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let clock = Arc::new(AtomicU64::new(1_000));
        let guard_clock = clock.clone();
        let guard = Guard::open_with_clock(&path, PinPolicy::default(), move || {
            guard_clock.load(Ordering::Relaxed)
        })
        .expect("open pin file");
        let (save, refresh) = (Duration::from_secs(100), Duration::from_secs(3600));
        let slow = Duration::from_secs(1000);
        set_delays(&guard, save, refresh, save, slow);
        let last_save_took = |seconds| {
            guard.flush().unwrap();
            let mut shared = lock(&guard.shared);
            let took = &mut shared.pin_file.as_mut().unwrap().took;
            assert!(!took.is_zero(), "the time of the save was not measured");
            *took = Duration::from_secs(seconds);
        };
        let peer = PeerId::random();
        learn(&guard, peer);

        last_save_took(2);
        clock.fetch_add(1, Ordering::Relaxed);
        assert_planned(&guard, refresh, || learn(&guard, peer));
        let first = due(&guard);
        clock.fetch_add(1, Ordering::Relaxed);
        learn(&guard, peer);
        assert_eq!(due(&guard), first, "the plan moved back");
        // 100 times as long as the last save took.
        assert_planned(&guard, 100 * Duration::from_secs(2), || {
            learn(&guard, PeerId::random())
        });
        last_save_took(20);
        assert_planned(&guard, slow, || learn(&guard, PeerId::random()));

        // Only the end of a save shows how long the next one has to wait.
        guard.flush().unwrap();
        lock(&guard.shared).pin_file.as_mut().unwrap().running = true;
        learn(&guard, PeerId::random());
        assert_eq!(due(&guard), None, "planned during a save");
    }

    #[test]
    fn close_ends_automatic_saves_but_flush_still_works() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = open_fast(&path);
        let before = PeerId::random();
        let after_close = PeerId::random();
        learn(&guard, before);
        guard.close().unwrap();

        learn(&guard, after_close);
        thread::sleep(Duration::from_millis(60));
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert!(pins.contains_key(&before.to_base58()));
        assert!(!pins.contains_key(&after_close.to_base58()));
        guard.flush().unwrap();
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert!(pins.contains_key(&after_close.to_base58()));

        let nothing_to_save = open_fast(&path);
        // Its worker sleeps by now, so close must wake it.
        thread::sleep(Duration::from_millis(60));
        nothing_to_save.close().unwrap();
        wait_for_the_end_of_the_worker(&nothing_to_save);
    }

    #[test]
    fn a_restored_pin_is_saved() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = open_fast(&path);
        let peer = PeerId::random();
        let pin = Pin {
            level: 3,
            binding: true,
            last_refreshed: 1,
            last_suite: None,
        };
        assert!(guard.restore_pin(peer, pin));
        wait_saved(&guard);
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert_eq!(pins.get(&peer.to_base58()), Some(&pin));
    }

    #[test]
    fn status_counts_kinds_and_reports_the_last_save() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        let pin = Pin {
            level: 3,
            binding: true,
            last_refreshed: 0,
            last_suite: None,
        };
        // The clock shows 1000, and a pin lasts for 10.
        let pins = [0, 989, 990, 991, 1_000, 1_001, u64::MAX].map(|last_refreshed| {
            let pin = Pin {
                last_refreshed,
                ..pin
            };
            (PeerId::random().to_base58(), pin)
        });
        save_pins(&path, &BTreeMap::from(pins), None).unwrap();
        let policy = PinPolicy {
            capacity: 8,
            max_age: 10,
            ..PinPolicy::default()
        };
        let guard = Guard::open_with_clock(&path, policy, || 1_000).expect("open pin file");
        let status = guard.pin_file_status();
        assert_eq!(status.pins, 7);
        assert_eq!(status.capacity, 8);
        assert_eq!(status.expired, 3);
        assert_eq!(status.future, 2);
        assert!(status.last_saved.is_none());

        learn(&guard, PeerId::random());
        guard.flush().unwrap();
        assert!(guard.pin_file_status().last_saved.is_some());
    }

    #[test]
    fn open_logs_pins_that_are_ahead_of_the_clock() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        // A pin of this second is not ahead of the clock.
        let pins = [1_000, 1_001, 1_002].map(|last_refreshed| {
            let pin = Pin {
                level: 3,
                binding: true,
                last_refreshed,
                last_suite: None,
            };
            (PeerId::random().to_base58(), pin)
        });
        save_pins(&path, &BTreeMap::from(pins), None).unwrap();
        let open_at = |now| {
            let (subscriber, lines) = capture();
            let _default = tracing::subscriber::set_default(subscriber);
            Guard::open_with_clock(&path, PinPolicy::default(), move || now)
                .expect("open pin file");
            lines
        };
        assert!(open_at(1_002).lock().unwrap().is_empty());
        let lines = open_at(1_000);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("message=picr: stored pins are ahead of the clock"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("pins=2"), "{}", lines[0]);
    }

    #[test]
    fn missing_damaged_existing_and_dead_link_fail_without_replacing() {
        use std::error::Error as _;

        let dir = TestDir::new();
        let missing = dir.path().join("missing.bin");
        let error = match Guard::open(&missing, PinPolicy::default()) {
            Ok(_) => panic!("a missing pin file opened"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("create_pin_file"));
        assert!(error.source().is_some_and(|cause| cause.is::<io::Error>()));
        // A new file is no help when the old one is there.
        let denied = PinFileOpenError::Canonicalize {
            path: missing,
            source: io::ErrorKind::PermissionDenied.into(),
        };
        assert!(!denied.to_string().contains("create_pin_file"), "{denied}");

        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::write(&path, b"damaged").unwrap();
        let error = Guard::open(&path, PinPolicy::default())
            .err()
            .expect("a damaged pin file opened");
        assert!(
            error
                .source()
                .is_some_and(|cause| cause.is::<PinStoreLoadError>())
        );
        assert_eq!(fs::read(&path).unwrap(), b"damaged");

        let before = fs::read(&path).unwrap();
        assert!(create_pin_file(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);

        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;
        let target = dir.path().join("gone.bin");
        let link = dir.path().join("link.bin");
        symlink(&target, &link).unwrap();
        assert!(create_pin_file(&link).is_err());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_names_the_cause() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o200)).unwrap();
        if fs::read(&path).is_ok() {
            eprintln!("skipped: this user ignores file modes");
            return;
        }
        let error = Guard::open(&path, PinPolicy::default())
            .err()
            .expect("an unreadable pin file opened");
        assert!(error.to_string().contains("Permission denied"), "{error}");
    }

    #[test]
    fn the_key_of_a_pin_is_a_peer_id_in_base58_and_nothing_else() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/vectors/peer_ids.json"))
                .expect("a JSON file");
        let list = |value: &serde_json::Value| value.as_array().expect("a list").clone();
        let text = |value: &serde_json::Value| value.as_str().expect("a text").to_owned();
        let pin = Pin {
            level: 3,
            binding: true,
            last_refreshed: 100,
            last_suite: None,
        };
        let dir = TestDir::new();
        let open = |key: &str| {
            let path = dir.path().join(format!(
                "{}.bin",
                DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            save_pins(&path, &BTreeMap::from([(key.to_owned(), pin)]), None).unwrap();
            Guard::open(&path, PinPolicy::default())
        };

        let peers = list(&vectors["peers"]);
        for peer in &peers {
            let key = text(&peer["peerId"]);
            let guard = open(&key).expect("a peer ID in base58");
            assert_eq!(guard.export_pins(), [(key.parse().unwrap(), pin)]);
        }
        let cids = peers.iter().flat_map(|peer| list(&peer["cids"]));
        let invalid = list(&vectors["invalid"]);
        assert!(!invalid.is_empty());
        for key in cids.chain(invalid.iter().map(|case| case["text"].clone())) {
            let key = text(&key);
            let error = match open(&key) {
                Ok(_) => panic!("{key:?} opened"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("canonical base58"),
                "{key:?}: {error}"
            );
        }
        // What `open` refuses must not get into the file. These are values of the
        // type `PeerId`, but no peer IDs.
        let guard = Guard::new(PinPolicy::default()).expect("a valid policy");
        let mut odd = 0;
        for case in &invalid {
            if let Ok(peer) = text(&case["text"]).parse::<PeerId>() {
                assert!(!guard.restore_pin(peer, pin), "{}", case["why"]);
                odd += 1;
            }
        }
        assert_eq!(odd, 2, "an empty key, and a hash of 31 bytes");
        assert!(guard.export_pins().is_empty());
    }

    #[test]
    fn failed_saves_log_once_per_series_and_recovery() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = Guard::open(&path, PinPolicy::default()).expect("open pin file");
        let hour = Duration::from_secs(3600);
        set_delays(&guard, hour, hour, hour, hour);
        let Some(repair) = fail_saves(&path) else {
            return;
        };
        learn(&guard, PeerId::random());

        let (subscriber, lines) = capture();
        {
            let _default = tracing::subscriber::set_default(subscriber);
            // Only the first failure of a series gets a line, and at once.
            for _ in 0..3 {
                assert!(guard.flush().is_err());
                let lines = lines.lock().unwrap();
                assert_eq!(lines.len(), 1, "{lines:?}");
                assert!(
                    lines[0].contains("message=picr: saving the pins failed")
                        && lines[0].contains(DENIED),
                    "{}",
                    lines[0]
                );
            }
        }

        repair();
        let (subscriber, lines) = capture();
        {
            let _default = tracing::subscriber::set_default(subscriber);
            guard.flush().unwrap();
        }
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("message=picr: saving the pins works again"),
            "{}",
            lines[0]
        );
    }

    #[test]
    fn worker_thread_child() {
        let Some(path) = std::env::var_os("PICR_WORKER_CHILD") else {
            return;
        };
        #[cfg(target_os = "linux")]
        let before = threads();
        let clock = Arc::new(AtomicU64::new(1_000));
        let guard_clock = clock.clone();
        let guard = Guard::open_with_clock(PathBuf::from(path), PinPolicy::default(), move || {
            guard_clock.load(Ordering::Relaxed)
        })
        .expect("open pin file");
        fast_delays(&guard);
        let known = PeerId::random();
        learn(&guard, known);
        guard.flush().unwrap();
        for round in 0..20 {
            clock.fetch_add(1, Ordering::Relaxed);
            let outcome = guard.observe(&known, HYBRID_NOISE, &NoEvidence);
            assert_eq!(outcome.verdict, Verdict::Accept);
            learn(&guard, PeerId::random());
            if round % 3 == 0 {
                thread::yield_now();
            }
        }

        #[cfg(target_os = "linux")]
        assert_eq!(threads(), before + 1, "a guard has one worker");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dropped_guard_child() {
        let Some(path) = std::env::var_os("PICR_DROP_CHILD") else {
            return;
        };
        let before = threads();
        {
            let guard =
                Guard::open(PathBuf::from(path), PinPolicy::default()).expect("open pin file");
            let hour = Duration::from_secs(3600);
            set_delays(&guard, hour, hour, hour, hour);
            learn(&guard, PeerId::random());
        }
        for _ in 0..1000 {
            if threads() == before {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("the pin file worker did not end with its guard");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_the_last_guard_ends_the_worker_without_saving() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("guard::pinfile::tests::dropped_guard_child")
            .arg("--exact")
            .arg("--nocapture")
            .env("PICR_DROP_CHILD", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "drop child failed
stdout:
{}
stderr:
{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert!(pins.is_empty(), "a waiting change was saved after the drop");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn closed_guard_child() {
        let Some(path) = std::env::var_os("PICR_CLOSE_CHILD") else {
            return;
        };
        let before = threads();
        let guard = open_fast(Path::new(&path));
        learn(&guard, PeerId::random());
        guard.close().unwrap();
        for _ in 0..1000 {
            if threads() == before {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("close did not end the pin file worker");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn close_ends_the_worker() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("guard::pinfile::tests::closed_guard_child")
            .arg("--exact")
            .arg("--nocapture")
            .env("PICR_CLOSE_CHILD", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "close child failed
stdout:
{}
stderr:
{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replanning_does_not_start_more_workers() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("guard::pinfile::tests::worker_thread_child")
            .arg("--exact")
            .arg("--nocapture")
            .env("PICR_WORKER_CHILD", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "worker child failed
stdout:
{}
stderr:
{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn a_changed_file_after_another_failure_gets_one_line() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = Guard::open(&path, PinPolicy::default()).expect("open pin file");
        let hour = Duration::from_secs(3600);
        set_delays(&guard, hour, hour, hour, hour);
        let Some(repair) = fail_saves(&path) else {
            return;
        };
        learn(&guard, PeerId::random());
        assert!(guard.flush().is_err());
        repair();
        let external = Pin {
            level: 3,
            binding: true,
            last_refreshed: 1,
            last_suite: None,
        };
        save_pins(
            &path,
            &BTreeMap::from([(PeerId::random().to_base58(), external)]),
            None,
        )
        .unwrap();

        let (subscriber, lines) = capture();
        {
            let _default = tracing::subscriber::set_default(subscriber);
            assert!(matches!(
                guard.flush(),
                Err(PinStoreSaveError::Changed { .. })
            ));
            assert!(matches!(
                guard.flush(),
                Err(PinStoreSaveError::Changed { .. })
            ));
        }
        let lines = lines.lock().unwrap();
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("message=picr: saving the pins failed"))
                .count(),
            1,
            "{lines:?}"
        );
    }

    /// Without these pauses a busy node would write its pins all the time, and so
    /// would a node whose disk is full.
    #[test]
    fn the_worker_waits_for_the_planned_time() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = Guard::open(&path, PinPolicy::default()).expect("open pin file");
        let (short, hour) = (Duration::from_millis(5), Duration::from_secs(3600));
        set_delays(&guard, hour, hour, hour, hour);
        learn(&guard, PeerId::random());
        thread::sleep(Duration::from_millis(60));
        let status = guard.pin_file_status();
        assert!(status.last_saved.is_none(), "saved too early");

        let Some(repair) = fail_saves(&path) else {
            return;
        };
        set_delays(&guard, short, hour, hour, short);
        learn(&guard, PeerId::random());
        let deadline = Instant::now() + Duration::from_secs(20);
        while guard.pin_file_status().failed_saves == 0 {
            assert!(Instant::now() < deadline, "the worker did not try to save");
            thread::sleep(Duration::from_millis(2));
        }
        let retry = due(&guard).expect("the next try is planned");
        assert!(
            retry > Instant::now() + hour / 2,
            "the next try is too early"
        );
        repair();
    }

    /// Nothing is saved to a file that another program has changed. A worker that
    /// goes on would find a plan that it can never carry out, and never sleep again.
    #[test]
    fn a_changed_file_ends_the_worker() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = open_fast(&path);
        let external = Pin {
            level: 3,
            binding: true,
            last_refreshed: 1,
            last_suite: None,
        };
        let pins = BTreeMap::from([(PeerId::random().to_base58(), external)]);
        save_pins(&path, &pins, None).unwrap();
        learn(&guard, PeerId::random());

        wait_for_the_end_of_the_worker(&guard);
        let status = guard.pin_file_status();
        assert_eq!(status.failed_saves, 1, "{status:?}");
        learn(&guard, PeerId::random());
        assert_eq!(due(&guard), None, "planned a save that cannot work");
        assert_eq!(load_pins(&path, 100).unwrap().0, pins);
    }

    #[test]
    fn concurrent_create_is_exclusive() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        let mut creators = Vec::new();
        for _ in 0..16 {
            let path = path.clone();
            creators.push(thread::spawn(move || create_pin_file(path).is_ok()));
        }
        let successes = creators
            .into_iter()
            .map(|creator| creator.join().unwrap())
            .filter(|created| *created)
            .count();
        assert_eq!(successes, 1);
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert!(pins.is_empty());
    }

    #[test]
    fn open_follows_a_link_and_saves_the_real_file() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;

        let dir = TestDir::new();
        let real = dir.path().join("real-pins.bin");
        let link = dir.path().join("pins-link.bin");
        create_pin_file(&real).unwrap();
        symlink(&real, &link).unwrap();
        let peer = PeerId::random();

        let guard = open_fast(&link);
        // On Windows this path starts with \\?\, as Rust writes real paths.
        assert_eq!(
            guard.pin_file_status().path,
            Some(fs::canonicalize(&real).unwrap())
        );
        learn(&guard, peer);
        guard.close().unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let (pins, _) = load_pins(&real, 100).unwrap();
        assert!(pins.contains_key(&peer.to_base58()));
    }

    // "link/.." is the parent of the link's target, except on Windows.
    #[test]
    fn create_and_open_mean_the_same_file() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_dir as symlink;

        let dir = TestDir::new();
        let root = dir.path();
        fs::create_dir(root.join("app")).unwrap();
        fs::create_dir_all(root.join("releases/5")).unwrap();
        symlink(root.join("releases/5"), root.join("app/current")).unwrap();
        let path = root.join("app/current/../pins.bin");
        create_pin_file(&path).unwrap();
        let guard = open_fast(&path);
        learn(&guard, PeerId::random());
        guard.close().unwrap();
        assert_eq!(load_pins(&path, 100).unwrap().0.len(), 1);
    }

    #[test]
    fn two_guards_do_not_overwrite_each_other_and_changed_is_sticky() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let old = fs::read(&path).unwrap();
        let first = open_fast(&path);
        let second = open_fast(&path);
        let first_peer = PeerId::random();

        learn(&first, first_peer);
        first.flush().unwrap();
        learn(&second, PeerId::random());
        let changed = || matches!(second.flush(), Err(PinStoreSaveError::Changed { .. }));
        assert!(changed());
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert_eq!(pins.len(), 1);
        assert!(pins.contains_key(&first_peer.to_base58()));

        // The conflict stays until the process restarts, even with the exact
        // content that the second guard knows, and even without a file.
        fs::write(&path, &old).unwrap();
        assert!(changed());
        assert_eq!(fs::read(&path).unwrap(), old);
        fs::remove_file(&path).unwrap();
        assert!(changed());
        assert!(!path.exists());
    }

    #[test]
    fn pins_survive_a_start_in_1970() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let pinned = PeerId::random();
        let other = PeerId::random();

        let first = open_fast(&path);
        learn(&first, pinned);
        first.close().unwrap();

        let in_1970 =
            Guard::open_with_clock(&path, PinPolicy::default(), || 0).expect("open pin file");
        fast_delays(&in_1970);
        assert_eq!(in_1970.pin_file_status().future, 1);
        learn(&in_1970, other);
        in_1970.close().unwrap();
        let weak = in_1970.observe(&pinned, "/noise", &NoEvidence);
        assert_eq!(weak.verdict, Verdict::Refuse);

        let corrected = open_fast(&path);
        let weak = corrected.observe(&pinned, "/noise", &NoEvidence);
        assert_eq!(weak.verdict, Verdict::Refuse);
    }

    #[test]
    fn a_failed_save_retries_and_then_clears_the_error() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = Guard::open(&path, PinPolicy::default()).expect("open pin file");
        // Every other save is an hour away, so only the retry can end this.
        let hour = Duration::from_secs(3600);
        let short = Duration::from_millis(5);
        set_delays(&guard, hour, hour, short, short);

        for change_after_the_failure in [false, true] {
            let peer = PeerId::random();
            let later = PeerId::random();
            let Some(repair) = fail_saves(&path) else {
                return;
            };
            learn(&guard, peer);
            assert!(guard.flush().is_err());
            if change_after_the_failure {
                learn(&guard, later);
            }
            let failed = guard.pin_file_status();
            assert!(failed.failed_saves >= 1);
            let error = failed.last_error.as_deref().expect("save error");
            assert!(error.contains(DENIED), "{error}");
            assert!(failed.unsaved);

            repair();
            wait_saved(&guard);
            let saved = guard.pin_file_status();
            // The writer can fail again before the repair.
            assert!(saved.failed_saves >= failed.failed_saves);
            assert!(saved.last_error.is_none());
            let (pins, _) = load_pins(&path, 100).unwrap();
            assert!(pins.contains_key(&peer.to_base58()));
            assert_eq!(
                pins.contains_key(&later.to_base58()),
                change_after_the_failure
            );
        }
    }

    #[test]
    fn sigkill_child() {
        let Ok(path) = std::env::var("PICR_PINFILE_CHILD") else {
            return;
        };
        let guard = Guard::open(&path, PinPolicy::default()).expect("open pin file");
        loop {
            let peer = PeerId::random();
            learn(&guard, peer);
            guard.flush().unwrap();
            println!("saved {}", peer.to_base58());
        }
    }

    #[test]
    fn pins_confirmed_by_flush_survive_sigkill() {
        use std::io::{BufRead, BufReader, Read};
        use std::process::Stdio;

        if std::env::var_os("PICR_PINFILE_CHILD").is_some() {
            return;
        }
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let executable = std::env::current_exe().unwrap();
        let mut saved = Vec::new();

        for _ in 0..20 {
            let mut child = Command::new(&executable)
                .arg("guard::pinfile::tests::sigkill_child")
                .arg("--exact")
                .arg("--nocapture")
                .env("PICR_PINFILE_CHILD", &path)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let mut lines = BufReader::new(stdout);
            let mut seen = Vec::new();
            let random = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let enough = 1 + (random % 30) as usize;
            let mut confirmed = 0;
            while confirmed < enough {
                let mut line = String::new();
                assert!(lines.read_line(&mut line).unwrap() != 0, "child ended");
                if line.starts_with("saved ") {
                    confirmed += 1;
                }
                seen.push(line);
            }
            thread::sleep(Duration::from_micros((random % 3000) as u64));
            child.kill().unwrap();
            child.wait().unwrap();
            let mut rest = String::new();
            lines.into_inner().read_to_string(&mut rest).unwrap();
            for line in seen
                .iter()
                .flat_map(|line| line.lines())
                .chain(rest.lines())
            {
                if let Some(peer) = line.strip_prefix("saved ") {
                    saved.push(peer.to_owned());
                }
            }
        }
        assert!(!saved.is_empty(), "no child confirmed a flush");

        let guard = Guard::open(&path, PinPolicy::default()).expect("open after SIGKILL");
        let pins = guard.export_pins();
        for peer in &saved {
            let peer = PeerId::from_str(peer).unwrap();
            assert!(
                pins.iter()
                    .any(|(saved_peer, pin)| saved_peer == &peer && pin.level == 3),
                "the confirmed pin of {peer} is lost"
            );
        }
    }

    #[test]
    fn full_disk_failure_preserves_the_old_file_and_memory_protection() {
        let Some(small) = std::env::var_os("PICR_SMALL_DIR") else {
            eprintln!("needs a small file system: tools/small_disk.sh cargo test");
            return;
        };
        let dir = PathBuf::from(small).join(format!("picr-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = Guard::open(&path, PinPolicy::default()).expect("open pin file");
        fast_delays(&guard);
        let before = PeerId::random();
        let after = PeerId::random();
        learn(&guard, before);
        guard.flush().unwrap();

        // Never fill a normal disk, whatever the variable points to.
        let filler = dir.join("filler");
        let error = fs::write(&filler, vec![0; 1024 * 1024]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);

        learn(&guard, after);
        let error = guard.flush().unwrap_err();
        let PinStoreSaveError::Io { source, .. } = error else {
            panic!("saving on a full disk: {error:?}");
        };
        assert_eq!(source.kind(), io::ErrorKind::StorageFull);
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert_eq!(pins.len(), 1);
        assert!(pins.contains_key(&before.to_base58()));
        assert!(fs::read_dir(&dir).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")
        }));
        let weak = guard.observe(&after, "/noise", &NoEvidence);
        assert_eq!(weak.verdict, Verdict::Refuse);

        let second = dir.join("second.bin");
        let error = create_pin_file(&second).unwrap_err();
        assert!(
            error_with_sources(&error).contains("No space left"),
            "{error:?}"
        );
        assert!(!second.exists());

        fs::remove_file(filler).unwrap();
        guard.flush().unwrap();
        let (pins, _) = load_pins(&path, 100).unwrap();
        assert_eq!(pins.len(), 2);
        assert!(pins.contains_key(&before.to_base58()));
        assert!(pins.contains_key(&after.to_base58()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_observe_reset_and_flush_finish_with_the_memory_pins() {
        let dir = TestDir::new();
        let path = dir.path().join("pins.bin");
        create_pin_file(&path).unwrap();
        let guard = open_fast(&path);
        let mut workers = Vec::new();
        for _ in 0..4 {
            let guard = guard.clone();
            workers.push(thread::spawn(move || {
                for index in 0..10 {
                    let peer = PeerId::random();
                    learn(&guard, peer);
                    if index % 3 == 0 {
                        guard.flush().unwrap();
                    }
                    if index % 5 == 0 {
                        let _ = guard.reset(&peer);
                    }
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        guard.close().unwrap();

        let memory: BTreeMap<_, _> = guard
            .export_pins()
            .into_iter()
            .map(|(peer, pin)| (peer.to_base58(), pin))
            .collect();
        let (file, _) = load_pins(&path, 10_000).unwrap();
        assert_eq!(file, memory);
    }
}
