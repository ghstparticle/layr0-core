#![no_main]
//! Robustness: process_inbound on a fresh session must never panic/OOM/hang.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sm = layr0_fuzz::fresh_session();
    let _ = sm.process_inbound(data);
});
