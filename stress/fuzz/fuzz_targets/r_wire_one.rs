#![no_main]
//! Robustness: TypeOneHeader::decode_from must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{TypeOneHeader, WireDecode};

fuzz_target!(|data: &[u8]| {
    let _ = TypeOneHeader::decode_from(data);
});
