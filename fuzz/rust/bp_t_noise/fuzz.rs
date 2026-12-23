#[path = "../../../impl/picr-libp2p-rs/src/bp_t_noise.rs"]
mod bp_t_noise;

use std::slice;

pub fn fuzz_input(input: &[u8]) {
    let Ok(Some(offer)) = bp_t_noise::decode_offer_carrier(input) else {
        return;
    };
    let encoded = offer
        .encode()
        .expect("decoded carrier offer does not encode");
    let decoded_again =
        picr_core::Offer::decode(&encoded).expect("encoded carrier offer does not decode");
    assert_eq!(
        decoded_again, offer,
        "carrier offer round trip changed value"
    );
    let field = bp_t_noise::encode_offer_field(&offer)
        .expect("decoded carrier offer does not encode as a carrier");
    let canonical = bp_t_noise::decode_offer_carrier(&field)
        .expect("canonical carrier does not decode")
        .expect("canonical carrier lost its offer");
    assert_eq!(
        canonical, offer,
        "canonical carrier round trip changed value"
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
