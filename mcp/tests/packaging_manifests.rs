use std::path::{Path, PathBuf};

use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("mcp crate sits directly under workspace root")
        .to_path_buf()
}

fn read_layr0_crate_version(root: &Path) -> String {
    let cargo_toml =
        std::fs::read_to_string(root.join("layr0/Cargo.toml")).expect("read layr0/Cargo.toml");
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version = \"") {
            if let Some(ver) = rest.strip_suffix('"') {
                return ver.to_string();
            }
        }
    }
    panic!("could not find version in layr0/Cargo.toml");
}

fn read_json(path: &Path) -> Value {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse JSON {}: {e}", path.display()))
}

fn is_valid_sha256_or_placeholder(val: &str) -> bool {
    let is_real_hex =
        val.len() == 64 && val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let is_all_zero = val.bytes().all(|b| b == b'0');
    let is_placeholder = val.starts_with("REPLACE_WITH_")
        && val.ends_with("_SHA256")
        && val
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    (is_real_hex && !is_all_zero) || is_placeholder
}

/// Validates `server.json` against the Official MCP Registry `2025-12-11` structure
/// while explicitly allowing pre-release `REPLACE_WITH_*_SHA256` placeholders (which
/// the live registry rejects fail-closed until stamped from tagged `.mcpb` releases).
#[test]
fn official_mcp_registry_server_json_structure_and_placeholders() {
    let root = repo_root();
    let expected_version = read_layr0_crate_version(&root);
    let doc = read_json(&root.join("server.json"));

    assert_eq!(
        doc["$schema"].as_str(),
        Some("https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
    );
    assert_eq!(doc["name"].as_str(), Some("io.github.ghstparticle/layr0"));
    assert_eq!(doc["version"].as_str(), Some(expected_version.as_str()));
    assert_eq!(doc["websiteUrl"].as_str(), Some("https://layr0.dev"));

    let desc = doc["description"]
        .as_str()
        .expect("server.json description must be a string");
    assert!(!desc.trim().is_empty());
    assert!(
        desc.chars().count() <= 100,
        "Official MCP Registry description maxLength is 100 chars, got {}",
        desc.chars().count()
    );

    assert_eq!(
        doc["repository"]["url"].as_str(),
        Some("https://github.com/ghstparticle/layr0-core")
    );
    assert_eq!(doc["repository"]["source"].as_str(), Some("github"));
    assert!(
        doc.get("remotes").is_none(),
        "Track 1 local-custody server.json must not claim a remote endpoint"
    );

    let packages = doc["packages"]
        .as_array()
        .expect("server.json packages must be an array");
    assert_eq!(packages.len(), 3, "expected 3 platform mcpb packages");

    for target in [
        "universal-apple-darwin",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
    ] {
        let expected_url = format!(
            "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v{expected_version}/layr0-{expected_version}-{target}.mcpb"
        );
        let pkg = packages
            .iter()
            .find(|p| p["identifier"].as_str() == Some(expected_url.as_str()))
            .unwrap_or_else(|| panic!("missing mcpb package entry for {target}"));
        assert_eq!(pkg["registryType"].as_str(), Some("mcpb"));
        assert_eq!(pkg["transport"]["type"].as_str(), Some("stdio"));
        let sha = pkg["fileSha256"]
            .as_str()
            .expect("mcpb package must declare fileSha256");
        assert!(
            is_valid_sha256_or_placeholder(sha),
            "invalid fileSha256 for {target}: {sha}"
        );
        let env_vars = pkg["environmentVariables"]
            .as_array()
            .expect("environmentVariables must be an array");
        assert!(env_vars
            .iter()
            .any(|v| v["name"].as_str() == Some("LAYR0_AGENT_SOCKET")));
        assert!(env_vars
            .iter()
            .any(|v| v["name"].as_str() == Some("LAYR0_STATE_DIR")));
        for var in env_vars {
            assert_eq!(
                var["isSecret"].as_bool(),
                Some(false),
                "path env vars must not be marked secret"
            );
        }
    }
}

#[test]
fn mcpb_manifest_and_unified_plugin_manifests_are_valid_and_synced() {
    let root = repo_root();
    let expected_version = read_layr0_crate_version(&root);

    // 1. Desktop Extension (.mcpb) manifest
    let mcpb = read_json(&root.join("packaging/mcpb/manifest.json"));
    assert_eq!(mcpb["manifest_version"].as_str(), Some("0.4"));
    assert_eq!(mcpb["name"].as_str(), Some("layr0"));
    assert_eq!(mcpb["version"].as_str(), Some(expected_version.as_str()));
    assert_eq!(mcpb["server"]["type"].as_str(), Some("binary"));
    assert_eq!(mcpb["server"]["entry_point"].as_str(), Some("server/layr0"));
    assert_eq!(
        mcpb["server"]["mcp_config"]["command"].as_str(),
        Some("${__dirname}/server/layr0")
    );
    assert_eq!(
        mcpb["server"]["mcp_config"]["args"],
        serde_json::json!(["mcp"])
    );
    // Regression for PR #130 P1: manifest must not inject optional `${user_config.*}`
    // env substitutions (which upstream mcpb leaves literal when unset, bypassing custody).
    let mcpb_raw = std::fs::read_to_string(root.join("packaging/mcpb/manifest.json"))
        .expect("read packaging/mcpb/manifest.json");
    assert!(
        !mcpb_raw.contains("${user_config."),
        "packaging/mcpb/manifest.json must not contain optional ${{user_config.*}} env substitution"
    );
    assert!(
        mcpb["server"]["mcp_config"].get("env").is_none(),
        "packaging/mcpb/manifest.json should let layr0 mcp default to ~/.config/layr0"
    );

    // 2. Claude Code plugin + marketplace manifests
    let claude_plugin = read_json(&root.join(".claude-plugin/plugin.json"));
    assert_eq!(claude_plugin["name"].as_str(), Some("layr0"));
    assert_eq!(
        claude_plugin["version"].as_str(),
        Some(expected_version.as_str())
    );
    assert_eq!(
        claude_plugin["mcpServers"]["layr0"]["command"].as_str(),
        Some("layr0")
    );
    assert_eq!(
        claude_plugin["mcpServers"]["layr0"]["args"],
        serde_json::json!(["mcp"])
    );

    let claude_mkt = read_json(&root.join(".claude-plugin/marketplace.json"));
    assert_eq!(claude_mkt["name"].as_str(), Some("layr0-core"));
    let mkt_plugins = claude_mkt["plugins"]
        .as_array()
        .expect("marketplace plugins array");
    assert_eq!(mkt_plugins.len(), 1);
    assert_eq!(mkt_plugins[0]["name"].as_str(), Some("layr0"));
    assert_eq!(
        mkt_plugins[0]["version"].as_str(),
        Some(expected_version.as_str())
    );
    assert_eq!(
        mkt_plugins[0]["source"]["url"].as_str(),
        Some("https://github.com/ghstparticle/layr0-core.git")
    );

    // 3. Antigravity native plugin + mcp_config.json
    let agy_plugin = read_json(&root.join(".antigravity-plugin/plugin.json"));
    assert_eq!(agy_plugin["name"].as_str(), Some("layr0"));
    assert_eq!(
        agy_plugin["version"].as_str(),
        Some(expected_version.as_str())
    );
    let mcp_cfg = read_json(&root.join("mcp_config.json"));
    assert_eq!(
        mcp_cfg["mcpServers"]["layr0"]["command"].as_str(),
        Some("layr0")
    );
    assert_eq!(
        mcp_cfg["mcpServers"]["layr0"]["args"],
        serde_json::json!(["mcp"])
    );

    // 4. Orca declarative plugin manifest
    let orca = read_json(&root.join("orca-plugin.json"));
    assert_eq!(orca["manifestVersion"].as_u64(), Some(2));
    assert_eq!(orca["execution"].as_str(), Some("declarative"));
    assert_eq!(orca["id"].as_str(), Some("layr0"));
    assert_eq!(orca["version"].as_str(), Some(expected_version.as_str()));
    assert_eq!(orca["engines"]["orca"].as_str(), Some(">=1.4.276"));
    let orca_servers = orca["contributes"]["mcpServers"]
        .as_array()
        .expect("orca contributes.mcpServers");
    assert_eq!(orca_servers.len(), 1);
    assert_eq!(orca_servers[0]["name"].as_str(), Some("layr0"));
    assert_eq!(orca_servers[0]["command"].as_str(), Some("layr0"));
    assert_eq!(orca_servers[0]["args"], serde_json::json!(["mcp"]));

    // 5. Homebrew formula template + ClawHub / skills.sh SKILL.md
    let formula = std::fs::read_to_string(root.join("packaging/homebrew/layr0.rb"))
        .expect("read packaging/homebrew/layr0.rb");
    assert!(formula.contains(&format!("version \"{expected_version}\"")));
    assert!(
        formula.contains("https://github.com/ghstparticle/layr0-core/releases/download/layr0-v")
    );
    assert!(formula.contains("bin.install \"layr0\""));

    let skill = std::fs::read_to_string(root.join("skills/layr0/SKILL.md"))
        .expect("read skills/layr0/SKILL.md");
    assert!(skill.contains(&format!("version: \"{expected_version}\"")));
    assert!(skill.contains("untrusted_peer_data"));
    assert!(skill.contains("Private keys NEVER leave"));
}
