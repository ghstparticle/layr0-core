#![no_main]
//! Robustness: HandshakeRespPQ (0x08) decode must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{HandshakeRespPQ, WireDecode};

fuzz_target!(|data: &[u8]| {
    let _ = HandshakeRespPQ::decode_from(data);
});
