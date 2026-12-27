#![no_main]
//! .eml and MIME parser, with the line-ending and address properties.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::eml_check(data) {
        panic!("DIFFERENTIAL r_eml: {e}");
    }
});
