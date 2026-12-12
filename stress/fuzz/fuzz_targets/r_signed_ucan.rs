#![no_main]
//! Robustness: SignedUcan::from_bytes must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::auth::ucan::SignedUcan;

fuzz_target!(|data: &[u8]| {
    let _ = SignedUcan::from_bytes(data);
});
