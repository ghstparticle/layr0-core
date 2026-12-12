//! Emit the canonical `AgentCard` JSON Schema to stdout.
//!
//! Run: `cargo run -p layr0-sdk --example emit_schema > sdk/schema/agent_card.schema.json`
//!
//! The committed `sdk/schema/agent_card.schema.json` is the contract consumed by the
//! directory in Stage 2 for `POST /cards` validation. Any change to the `AgentCard`
//! struct must be followed by re-running this example and committing the new schema.
//! `sdk/tests/schema.rs` enforces this at CI time.

use layr0_sdk::agent_card::AgentCard;
use schemars::schema_for;

fn main() {
    let schema = schema_for!(AgentCard);
    let json = serde_json::to_string_pretty(&schema).expect("serialize schema");
    println!("{json}");
}
