#![no_main]
//! Differential: HandshakeInitPQ (0x07) round-trip, 1,254 and 1,270 byte forms.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::HandshakeInitPQ;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::wire_v2_diff::<HandshakeInitPQ>(data) {
        panic!("DIFFERENTIAL d_wire_init_pq: {e}");
    }
});
