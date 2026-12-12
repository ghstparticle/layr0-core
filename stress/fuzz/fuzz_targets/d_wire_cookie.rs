#![no_main]
//! Differential: CookieChallengePacket masked round-trip (20-byte packet; byte 1
//! is the reserved don't-care, already excluded by the [2..size] compare).
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{CookieChallengePacket, COOKIE_CHALLENGE_SIZE};

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::wire_diff::<CookieChallengePacket>(data, COOKIE_CHALLENGE_SIZE) {
        panic!("DIFFERENTIAL wire_cookie: {e}");
    }
});
