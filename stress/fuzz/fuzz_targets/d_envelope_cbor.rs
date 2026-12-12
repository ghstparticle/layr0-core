#![no_main]
//! Differential: Envelope CBOR must be a canonical fixed point (idempotence).
//! A counterexample = the decoder's own canonical form drifts = silent corruption.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::envelope_idempotent(data) {
        panic!("DIFFERENTIAL envelope: {e}");
    }
});
