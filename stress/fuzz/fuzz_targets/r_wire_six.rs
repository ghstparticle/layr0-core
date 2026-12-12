#![no_main]
//! Robustness: TypeSixHeader::decode_from must never panic on any input.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{TypeSixHeader, WireDecode};

fuzz_target!(|data: &[u8]| {
    let _ = TypeSixHeader::decode_from(data);
});
