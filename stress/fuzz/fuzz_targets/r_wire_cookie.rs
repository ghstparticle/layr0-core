#![no_main]
//! Robustness: CookieChallengePacket::decode_from must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{CookieChallengePacket, WireDecode};

fuzz_target!(|data: &[u8]| {
    let _ = CookieChallengePacket::decode_from(data);
});
