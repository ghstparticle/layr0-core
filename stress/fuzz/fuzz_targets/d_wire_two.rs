#![no_main]
//! Differential: TypeTwoHeader masked round-trip (16-byte header).
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{TypeTwoHeader, TYPE_TWO_HEADER_SIZE};

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::wire_diff::<TypeTwoHeader>(data, TYPE_TWO_HEADER_SIZE) {
        panic!("DIFFERENTIAL wire_two: {e}");
    }
});
