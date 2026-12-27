#![no_main]
//! did:webvh log and witness verifier.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::webvh_log_check(data) {
        panic!("DIFFERENTIAL r_webvh_log: {e}");
    }
});
