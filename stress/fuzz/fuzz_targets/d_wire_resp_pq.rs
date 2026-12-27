#![no_main]
//! Differential: HandshakeRespPQ (0x08) round-trip, 1,188 bytes.
use libfuzzer_sys::fuzz_target;
use layr0_core::protocol::wire::HandshakeRespPQ;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = layr0_fuzz::wire_v2_diff::<HandshakeRespPQ>(data) {
        panic!("DIFFERENTIAL d_wire_resp_pq: {e}");
    }
});
