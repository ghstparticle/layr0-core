#![no_main]
//! Robustness: UcanToken::from_cbor must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::auth::ucan::UcanToken;

fuzz_target!(|data: &[u8]| {
    let _ = UcanToken::from_cbor(data);
});
