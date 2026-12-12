//! SEAM DISPATCH — ORCHESTRATOR-OWNED. Routes a case to the agent-owned runner
//! submodule by input shape. Agents fill `decode_run` and `session_run`; they do
//! NOT edit this file or lib.rs (including the panic/timeout/oom guards' meaning).

use crate::{Case, CaseInput, Outcome};

pub mod decode_run; // Agent 1
pub mod session_run; // Agent 2

pub fn execute(case: &Case) -> Outcome {
    match &case.input {
        CaseInput::RawDecode(_) | CaseInput::UcanVerify { .. } | CaseInput::SenderMac { .. } => {
            decode_run::execute(case)
        }
        CaseInput::Inbound { .. } => session_run::execute(case),
    }
}
