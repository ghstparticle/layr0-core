#![no_main]
//! Differential: TypeSixHeader masked round-trip (20-byte header).
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::{TypeSixHeader, TYPE_SIX_HEADER_SIZE};

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::wire_diff::<TypeSixHeader>(data, TYPE_SIX_HEADER_SIZE) {
        panic!("DIFFERENTIAL wire_six: {e}");
    }
});
