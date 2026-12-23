use picr_core::{MAX_PQ_LEVEL, PinPolicy, PinStore};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::slice;
use std::sync::OnceLock;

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

fn input_path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("picr-snapshot-fuzz-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create snapshot fuzz directory");
        dir.join("input.bin")
    })
}

fn snapshot_records(store: &PinStore<String>) -> BTreeMap<String, picr_core::Pin> {
    store
        .iter()
        .map(|(peer, pin)| (peer.clone(), *pin))
        .collect()
}

pub fn fuzz_input(input: &[u8]) {
    if input.is_empty() {
        return;
    }
    let flags = input[0];
    let payload = &input[1..];
    let capacity = 1 + usize::from((flags >> 2) & 0x7);
    let now = 1000 + u64::from(flags >> 5) * 300;
    let repaired = if flags & 1 == 0 {
        None
    } else {
        let mut out = Vec::with_capacity(payload.len() + 4);
        out.extend_from_slice(payload);
        out.extend_from_slice(&crc32(payload).to_le_bytes());
        Some(out)
    };
    let snapshot = repaired.as_deref().unwrap_or(payload);

    let path = input_path();
    fs::write(path, snapshot).expect("write snapshot fuzz input");
    let mut policy = PinPolicy::default();
    policy.capacity = capacity;
    let Ok(report) = PinStore::load_from_file_with_report(path, policy.clone(), now) else {
        return;
    };
    let records = snapshot_records(&report.store);
    assert!(records.len() <= capacity, "decoded records exceed capacity");
    assert!(
        report.clamped_records <= records.len(),
        "clamped count exceeds decoded records"
    );
    for (peer, pin) in &records {
        assert!(
            peer.len() as u64 <= picr_core::MAX_KEY_BYTES,
            "decoded oversize key"
        );
        assert!(pin.level <= MAX_PQ_LEVEL, "decoded level above maximum");
        assert!(
            pin.level > 0 || pin.binding,
            "decoded record without evidence"
        );
        assert!(pin.last_refreshed <= now, "decoded future timestamp");
    }

    let roundtrip_path = path.with_file_name("roundtrip.bin");
    report
        .store
        .save_to_file(&roundtrip_path)
        .expect("loaded snapshot does not save");
    let encoded = fs::read(&roundtrip_path).expect("read saved snapshot");
    if report.clamped_records == 0 {
        assert_eq!(
            encoded, snapshot,
            "unclamped snapshot round trip changed bytes"
        );
    }
    let reloaded = PinStore::load_from_file_with_report(&roundtrip_path, policy, now)
        .expect("saved snapshot does not reload");
    assert_eq!(reloaded.clamped_records, 0, "saved snapshot clamps records");
    assert_eq!(
        snapshot_records(&reloaded.store),
        records,
        "snapshot round trip changed records"
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    let input = if data.is_null() {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, size) }
    };
    fuzz_input(input);
    0
}
