#![no_main]
//! Robustness (DEEP): seal the fuzz input as plaintext, then run process_inbound
//! on the sealed packet — reaches the decrypt + post-decrypt (envelope/fragment/
//! oversight) logic on every input, unlike r_process_inbound (raw bytes, which
//! mostly hit the shallow AEAD/wire reject path). libFuzzer mutates the plaintext.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    layr0_fuzz::deliver_sealed(data);
});
