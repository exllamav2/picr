#[path = "../../../impl/picr-libp2p-rs/src/negotiation/decode.rs"]
mod decode;

use std::slice;

pub fn fuzz_input(input: &[u8]) {
    // One frame, by the same rules as negotiation::read_frame.
    let Ok(Some((prefix, length))) = decode::frame_length(input) else {
        return;
    };
    if input.len() < prefix + length {
        return;
    }
    let raw = &input[..prefix + length];
    let Ok(line) = decode::frame_line(raw, prefix) else {
        return;
    };
    if !line.starts_with(decode::PREFIX.as_bytes()) {
        return;
    }
    for role in [decode::Role::Dialer, decode::Role::Listener] {
        let Ok(protocols) = decode::decode(line, role) else {
            continue;
        };
        // A decoded message has exactly one encoding: its own.
        let encoded = decode::encode(role, &protocols)
            .expect("decoded message does not encode");
        assert_eq!(encoded, raw, "message round trip changed bytes");
        assert_eq!(
            decode::check(&protocols, &protocols, &protocols[0]),
            Ok(()),
            "a list checks cleanly against itself"
        );
    }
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
