#![no_main]
//! Differential: UCAN token CBOR canonical-fixed-point (idempotence).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::ucan_idempotent(data) {
        panic!("DIFFERENTIAL ucan: {e}");
    }
});
