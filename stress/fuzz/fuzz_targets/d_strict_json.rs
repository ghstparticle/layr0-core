#![no_main]
//! Differential: strict JSON parser against serde_json.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::strict_json_diff(data) {
        panic!("DIFFERENTIAL d_strict_json: {e}");
    }
});
