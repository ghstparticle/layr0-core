#![no_main]
//! RFC 9421 Signature-Input header parser.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::httpsig_input_check(data) {
        panic!("DIFFERENTIAL r_httpsig_input: {e}");
    }
});
