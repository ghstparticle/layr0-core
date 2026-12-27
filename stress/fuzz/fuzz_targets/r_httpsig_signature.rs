#![no_main]
//! RFC 9421 Signature header parser.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::httpsig_signature_check(data) {
        panic!("DIFFERENTIAL r_httpsig_signature: {e}");
    }
});
