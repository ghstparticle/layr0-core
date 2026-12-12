#![no_main]
//! Differential: a decoded TypeOneHeader must round-trip its real field bytes
//! (masked for don't-cares). A counterexample = silent corruption (a consistent
//! field mis-read), which robustness/security fuzzing can't see.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::wire_one_diff(data) {
        panic!("DIFFERENTIAL wire_one: {e}");
    }
});
