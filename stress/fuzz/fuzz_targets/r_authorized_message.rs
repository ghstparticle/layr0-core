#![no_main]
//! Authorized-message, delegation bundle and approval JSON.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::authorized_message_check(data) {
        panic!("DIFFERENTIAL r_authorized_message: {e}");
    }
});
