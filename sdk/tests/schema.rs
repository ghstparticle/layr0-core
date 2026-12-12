//! Enforces that `sdk/schema/agent_card.schema.json` stays in sync with the
//! `AgentCard` Rust struct. Any change to the struct that isn't followed by
//! regenerating the schema fails CI here.
//!
//! Regenerate:
//! ```bash
//! cargo run -p layr0-sdk --example emit_schema > sdk/schema/agent_card.schema.json
//! ```

use layr0_sdk::agent_card::AgentCard;
use schemars::schema_for;

const COMMITTED_SCHEMA: &str = include_str!("../schema/agent_card.schema.json");

#[test]
fn agent_card_schema_is_in_sync_with_rust_struct() {
    let generated = schema_for!(AgentCard);
    let generated_json =
        serde_json::to_string_pretty(&generated).expect("generated schema must serialize");

    let committed: serde_json::Value =
        serde_json::from_str(COMMITTED_SCHEMA).expect("committed schema must be valid JSON");
    let generated_value: serde_json::Value =
        serde_json::from_str(&generated_json).expect("generated schema must be valid JSON");

    assert_eq!(
        generated_value, committed,
        "\n\nAgentCard JSON Schema drift detected.\n\
         The committed sdk/schema/agent_card.schema.json does not match what\n\
         schemars generates from the current Rust struct. Regenerate with:\n\
         \n\
         \tcargo run -p layr0-sdk --example emit_schema > sdk/schema/agent_card.schema.json\n\
         \n\
         and commit the result.\n"
    );
}
