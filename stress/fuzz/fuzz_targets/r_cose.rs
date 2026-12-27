#![no_main]
//! COSE_Sign1 / COSE_Sign parser.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::cose_check(data) {
        panic!("DIFFERENTIAL r_cose: {e}");
    }
});
