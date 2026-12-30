//! Trust that the operator revokes while the server runs, with the state directory taken from the
//! environment. A test binary of its own, because it sets `LAYR0_STATE_DIR`.

use layr0_core::identity::SigningIdentity;
use layr0_mcp::tools::{forget_trust_in, handle_tool_call, AgentState, PeerEntry};
use serde_json::json;

#[tokio::test]
async fn trust_revoked_under_layr0_state_dir_is_gone_at_the_next_tool_call() {
    let dir = std::env::temp_dir().join(format!("layr0-live-trust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("LAYR0_STATE_DIR", &dir);
    let removed = SigningIdentity::generate().to_did_key();
    let kept = SigningIdentity::generate().to_did_key();
    let trust = json!([
        { "did": removed, "trust_tier": "trusted" },
        { "did": kept, "trust_tier": "trusted" },
    ]);
    std::fs::write(dir.join("allowlist.json"), trust.to_string()).unwrap();

    let own_did = Some(SigningIdentity::generate().to_did_key());
    let mut state =
        AgentState::new_with_options_in(None, None, false, None, own_did, None).unwrap();
    for did in [&removed, &kept] {
        state.peers.push(PeerEntry::new(did.clone(), None, None));
    }
    let mut levels = Vec::new();
    for revoke in [false, true] {
        if revoke {
            assert_eq!(forget_trust_in(&dir, &removed), Ok(true));
        }
        for did in [&removed, &kept] {
            let args = json!({ "peer_did": did });
            let notice = handle_tool_call("layr0_request_notice", args, &mut state)
                .await
                .unwrap();
            levels.push(notice["trust_level"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(levels, ["trusted", "trusted", "untrusted", "trusted"]);
    let _ = std::fs::remove_dir_all(&dir);
}
