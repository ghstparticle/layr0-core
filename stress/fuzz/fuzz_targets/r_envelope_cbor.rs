#![no_main]
//! Robustness: Envelope::from_cbor must never panic (incl. CBOR depth bombs).
use libfuzzer_sys::fuzz_target;
use layr0_core::message::envelope::Envelope;

fuzz_target!(|data: &[u8]| {
    let _ = Envelope::from_cbor(data);
});
