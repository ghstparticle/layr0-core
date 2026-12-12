#![no_main]
//! Robustness: decode_packet_type must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::decode_packet_type;

fuzz_target!(|data: &[u8]| {
    let _ = decode_packet_type(data);
});
