#![no_main]
//! Robustness: HandshakeInitPQ (0x07) decode must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{HandshakeInitPQ, WireDecode};

fuzz_target!(|data: &[u8]| {
    let _ = HandshakeInitPQ::decode_from(data);
});
