//! Microbenchmarks for picr-core, standard library only.
//! Run from the workspace root: cargo run --release -p picr-core --example bench

use picr_core::*;
use std::cell::Cell;
use std::hint::black_box;
use std::time::Instant;

/// Stand-in for a peer identity: a 32 byte peer ID hash.
type Key = [u8; 32];

const REPS: usize = 9;
const NOW: u64 = 20_000_000;
/// Large enough that the size stores below never hit the capacity path.
const BIG_CAPACITY: usize = 1_000_000;

fn key(i: usize) -> Key {
    let mut k = [0u8; 32];
    k[..8].copy_from_slice(&(i as u64).to_be_bytes());
    k
}

fn sess(reg: &SuiteRegistry, suite: SuiteId, bound: bool) -> Session {
    if bound {
        let offer = Offer::new(0, vec![suite]);
        let binding = verify_binding(&offer, &offer, suite, reg).expect("bench binding verifies");
        Session::bound(NOW + 200, binding)
    } else {
        Session::unbound(NOW + 200, Some(suite))
    }
}

fn auth(key: Key) -> AuthenticatedPeer<Key> {
    AuthenticatedPeer::authenticate_with(&key, |_| true).expect("bench peer is authenticated")
}

fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

fn bench<R, F: FnMut() -> R>(iters: usize, warmup: usize, mut f: F) -> f64 {
    for _ in 0..warmup {
        black_box(f());
    }
    let mut samples = Vec::with_capacity(REPS);
    for _ in 0..REPS {
        let t = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
    }
    median(&mut samples)
}

fn fill(st: &mut PinStore<Key>, n: usize, live: bool) {
    let pin = Pin {
        level: 3,
        binding: true,
        last_refreshed: if live { NOW - 100 } else { 1 },
        last_suite: Some(0x11ec),
    };
    for i in 0..n {
        assert!(
            st.restore(key(i), pin, NOW),
            "benchmark restore failed at {i}"
        );
    }
    assert_eq!(st.len(), n, "unexpected benchmark occupancy");
}

fn bench_store<F: FnMut(&mut PinStore<Key>)>(
    size: usize,
    iters: usize,
    warmup: usize,
    live: bool,
    capacity: usize,
    mut f: F,
) -> f64 {
    let policy = PinPolicy {
        capacity,
        ..PinPolicy::default()
    };
    let mut warm = PinStore::new(policy.clone()).unwrap();
    fill(&mut warm, size, live);
    for _ in 0..warmup {
        f(&mut warm);
    }
    let mut samples = Vec::with_capacity(REPS);
    for _ in 0..REPS {
        let mut st = PinStore::new(policy.clone()).unwrap();
        fill(&mut st, size, live);
        let t = Instant::now();
        for _ in 0..iters {
            f(&mut st);
        }
        samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
    }
    median(&mut samples)
}

fn offer_bench() {
    println!("offer encode / decode, ns/op");
    println!("{:>8} {:>12} {:>12}", "suites", "encode", "decode");
    for n in [1usize, 4, 16] {
        let suites: Vec<SuiteId> = (0..n as u16)
            .map(|i| group::PRIVATE_USE_START + i)
            .collect();
        let offer = Offer::new(1, suites);
        let buf = offer.encode().unwrap();
        let enc = bench(20_000, 1_000, || offer.encode().unwrap());
        let dec = bench(20_000, 1_000, || Offer::decode(&buf).unwrap());
        println!("{:>8} {:>12.1} {:>12.1}", n, enc, dec);
    }
}

fn verify_bench() {
    let reg = SuiteRegistry::standard();
    let init = Offer::new(
        1,
        vec![group::X25519_MLKEM768, group::MLKEM768, group::X25519],
    );
    let resp = Offer::new(
        2,
        vec![
            group::X25519_MLKEM768,
            group::X25519,
            group::SECP384R1_MLKEM1024,
        ],
    );
    let ns = bench(50_000, 2_000, || {
        verify(&init, &resp, group::X25519_MLKEM768, &reg).unwrap()
    });
    println!("verify (3 suites per offer, standard registry): {ns:.1} ns/op");
}

fn observe_bench() {
    let reg = SuiteRegistry::standard();
    let hybrid = sess(&reg, group::X25519_MLKEM768, true);
    let classical = sess(&reg, group::X25519, false);
    let k0 = key(0);

    let new_peer = |size: usize| {
        let next = Cell::new(size);
        bench_store(size, 2_000, 200, true, BIG_CAPACITY, |st| {
            let k = key(next.get());
            next.set(next.get() + 1);
            let authenticated = auth(k);
            st.observe(&authenticated, &hybrid, &reg);
        })
    };
    let accept = |size: usize| {
        let authenticated = auth(k0);
        bench_store(size, 50_000, 1_000, true, BIG_CAPACITY, |st| {
            st.observe(&authenticated, &hybrid, &reg);
        })
    };
    let weakened = |size: usize| {
        let authenticated = auth(k0);
        bench_store(size, 20_000, 1_000, true, BIG_CAPACITY, |st| {
            st.observe(&authenticated, &classical, &reg);
        })
    };
    println!("PinStore::observe, ns/op (median of {REPS} reps)");
    println!("{:>42} {:>10} {:>10}", "scenario", "1k peers", "100k peers");
    let cases: [(&str, &dyn Fn(usize) -> f64); 3] = [
        ("new peer (insert + events)", &new_peer),
        ("known peer, live pin (accept)", &accept),
        ("known peer, SuiteWeakened", &weakened),
    ];
    for (name, f) in cases {
        println!("{name:<42} {:>10.1} {:>10.1}", f(1_000), f(100_000));
    }
}

/// Compare the live-store fast path with a full stale-record purge.
/// Each sample measures one observation.
fn capacity_edge_bench() {
    let reg = SuiteRegistry::standard();
    let s = sess(&reg, group::X25519_MLKEM768, true);
    let size = 100_000; // default PinPolicy::capacity
    let edge = |live: bool| {
        let policy = PinPolicy::default();
        let mut samples = Vec::with_capacity(REPS);
        for _ in 0..=REPS {
            let mut st = PinStore::new(policy.clone()).unwrap();
            fill(&mut st, size, live);
            let authenticated = auth(key(size));
            let t = Instant::now();
            let out = st.observe(&authenticated, &s, &reg);
            black_box(&out);
            samples.push(t.elapsed().as_nanos() as f64);
        }
        samples.remove(0); // first rep warms the allocator
        median(&mut samples)
    };
    println!(
        "capacity edge, single observe at {size} peers (purge scans only when a record can be stale)"
    );
    println!(
        "{:<52} {:>14.0}",
        "full, all stale (purge then insert)",
        edge(false)
    );
    println!(
        "{:<52} {:>14.0}",
        "full, none stale (StoreFull, peer not pinned)",
        edge(true)
    );
}

fn rss_bytes() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let line = status.lines().find(|l| l.starts_with("VmRSS")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024
}

fn memory_per_pin() {
    let before = rss_bytes();
    let mut st = PinStore::new(PinPolicy {
        capacity: BIG_CAPACITY,
        ..PinPolicy::default()
    })
    .unwrap();
    fill(&mut st, 100_000, true);
    let delta = rss_bytes().saturating_sub(before);
    println!("memory per stored pin (estimate, Key = [u8; 32]):");
    println!(
        "  size_of::<Key>() = {}, size_of::<Pin>() = {}, size_of::<(Key, Pin)>() = {}",
        std::mem::size_of::<Key>(),
        std::mem::size_of::<Pin>(),
        std::mem::size_of::<(Key, Pin)>()
    );
    let est = std::mem::size_of::<(Key, Pin)>() as f64 / 0.875 + 1.0;
    println!("  rough estimate: ~{est:.0} B/peer (control byte + ~12.5% load slack)");
    println!(
        "  measured VmRSS growth: {} B/peer over 100k peers ({before} -> {} bytes)",
        delta / 100_000,
        before + delta
    );
}

fn sys_info() -> (String, String) {
    let field = |file: &str, key: &str| {
        std::fs::read_to_string(file).ok().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(key))
                .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
        })
    };
    let cpu = field("/proc/cpuinfo", "model name").unwrap_or_else(|| "unknown".into());
    let rustc = std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    (cpu, rustc)
}

fn main() {
    let (cpu, rustc) = sys_info();
    println!("picr-core {} microbenchmark", env!("CARGO_PKG_VERSION"));
    println!("timer: std::time::Instant, {REPS} timed reps, median ns/op");
    println!("cpu: {cpu}");
    println!("rustc: {rustc}");
    println!();

    memory_per_pin();
    offer_bench();
    verify_bench();
    observe_bench();
    capacity_edge_bench();
}
