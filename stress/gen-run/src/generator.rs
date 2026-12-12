//! SEAM DISPATCH — ORCHESTRATOR-OWNED. Aggregates the two agent-owned generator
//! submodules. Agents fill `decode_gen` and `session_gen`; they do NOT edit this
//! file or lib.rs.

use crate::Case;

pub mod decode_gen; // Agent 1
pub mod session_gen; // Agent 2

pub fn generate(seed: u64, n: usize) -> Vec<Case> {
    // Split the budget: ~70% decode/verify surfaces, ~30% session pipeline
    // (matches spec.md §5 category weights). Each submodule sizes its own
    // categories from a domain-separated seed so dev/holdout draws differ.
    let n_decode = (n * 7) / 10;
    let n_session = n - n_decode;
    let mut cases = decode_gen::generate(seed ^ 0xD3C0DE, n_decode);
    cases.extend(session_gen::generate(seed ^ 0x5E5510, n_session));
    cases
}
