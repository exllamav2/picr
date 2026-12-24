//! Times a guard with a pin file, and measures the memory of its pins:
//! cargo run --release --example bench
//!
//! The file is in the temporary folder of the system. A save waits for that disk.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use libp2p::PeerId;
use picr_libp2p::picr_core::{Pin, PinPolicy};
use picr_libp2p::{Guard, create_pin_file};

const REPETITIONS: usize = 9;

/// Counts the bytes in use. The memory of the process would not do: it does not
/// shrink when a guard is dropped, and the next one takes the same place.
struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: every call goes to the allocator of the system unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        IN_USE.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

/// The peer ID of an Ed25519 key.
fn peer(index: usize) -> PeerId {
    let id = format!("\x00\x24\x08\x01\x12\x20{index:032}");
    PeerId::from_bytes(id.as_bytes()).expect("a peer ID")
}

/// The median time of a call, in milliseconds.
fn time<T>(mut call: impl FnMut() -> T) -> f64 {
    let mut samples: Vec<f64> = (0..REPETITIONS)
        .map(|_| {
            let start = Instant::now();
            let result = call();
            let taken = start.elapsed().as_secs_f64() * 1000.0;
            drop(result);
            taken
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[REPETITIONS / 2]
}

fn main() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    let pin = Pin {
        level: 3,
        binding: false,
        last_refreshed: now,
        last_suite: Some(0x11ec),
    };
    for pins in [1_000, 100_000] {
        let path = std::env::temp_dir().join(format!("picr-bench-{}.pins", std::process::id()));
        create_pin_file(&path).expect("create the file");
        let open = || Guard::open(&path, PinPolicy::default()).expect("open the file");
        let guard = open();
        for index in 0..pins {
            assert!(guard.restore_pin(peer(index), pin));
        }
        let save = time(|| {
            guard.restore_pin(peer(0), pin); // Something to save.
            guard.flush().expect("save the pins");
        });
        let opened = time(open);
        let before = IN_USE.load(Ordering::Relaxed);
        let again = open();
        let bytes = (IN_USE.load(Ordering::Relaxed) - before) / pins;
        println!(
            "{pins} pins: save {save:.1} ms, open {opened:.1} ms, {bytes} bytes per pin in memory"
        );
        drop((guard, again));
        fs::remove_file(&path).expect("remove the file");
    }
}
