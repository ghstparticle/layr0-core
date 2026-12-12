#![no_main]
//! Robustness: TypeTwoHeader::decode_from must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{TypeTwoHeader, WireDecode};

fuzz_target!(|data: &[u8]| {
    let _ = TypeTwoHeader::decode_from(data);
});
