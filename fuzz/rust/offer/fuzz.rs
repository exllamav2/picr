use picr_core::Offer;
use std::slice;

pub fn fuzz_input(input: &[u8]) {
    if let Ok(offer) = Offer::decode(input) {
        let encoded = offer.encode().expect("decoded offer does not encode");
        assert_eq!(encoded, input, "decode/encode round trip changed bytes");
        let decoded_again = Offer::decode(&encoded).expect("encoded offer does not decode");
        assert_eq!(decoded_again, offer, "round trip changed offer");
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
