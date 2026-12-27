#![no_main]
//! sealed-pq-v1 envelope: decode, re-encode, then header and signature check.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::sealed_envelope_check(data) {
        panic!("DIFFERENTIAL r_sealed_envelope: {e}");
    }
});
