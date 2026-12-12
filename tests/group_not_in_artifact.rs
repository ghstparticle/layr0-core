//! U1 regression: group messaging must not exist on the v0.1 release surface.
//!
//! The group AEAD path reuses a single (key, nonce) domain across senders
//! (known Critical). An enableable cargo feature still ships that crypto, so
//! the module is excluded from the crate entirely — default and `--all-features`
//! must both fail to compile `GroupSession`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Fails while `src/lib.rs` still contains `pub mod group;` (the pre-fix surface).
#[test]
fn lib_rs_does_not_declare_group_module() {
    let lib = fs::read_to_string(crate_root().join("src/lib.rs")).expect("read src/lib.rs");
    for (i, line) in lib.lines().enumerate() {
        let trimmed = line.trim();
        assert!(
            !trimmed.starts_with("pub mod group") && !trimmed.starts_with("mod group"),
            "src/lib.rs:{} declares a group module — group must not be compiled into v0.1: `{trimmed}`",
            i + 1
        );
    }
}

/// No published `group` / `unstable-group-*` feature that would let `--all-features`
/// compile the broken AEAD path.
#[test]
fn cargo_toml_has_no_group_feature() {
    let cargo = fs::read_to_string(crate_root().join("Cargo.toml")).expect("read Cargo.toml");
    let features = cargo
        .split("[features]")
        .nth(1)
        .unwrap_or("")
        .split('[')
        .next()
        .unwrap_or("");
    for line in features.lines() {
        let name = line.split('=').next().unwrap_or("").trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        assert!(
            !name.contains("group"),
            "Cargo.toml [features] must not advertise a group path (found `{name}`)"
        );
    }
}

/// `--all-features` still type-checks. Combined with no `mod group` and no
/// group feature, no group module exists in the crate. The rustdoc `compile_fail`
/// on `use layr0_core::group::GroupSession` is the consumer-facing check.
#[test]
fn all_features_build_stays_green_without_group() {
    let rustc = Command::new(env!("CARGO"))
        .args([
            "check",
            "-p",
            "layr0-core",
            "--offline",
            "--all-features",
            "--quiet",
        ])
        .current_dir(crate_root())
        .output()
        .expect("cargo check --all-features");
    assert!(
        rustc.status.success(),
        "cargo check -p layr0-core --all-features must stay green with group removed:\n{}",
        String::from_utf8_lossy(&rustc.stderr)
    );
}

/// The crate rustdoc carries a `compile_fail` example that names GroupSession.
#[test]
fn rustdoc_has_group_session_compile_fail() {
    let lib = fs::read_to_string(crate_root().join("src/lib.rs")).expect("read src/lib.rs");
    assert!(
        lib.contains("```compile_fail") && lib.contains("use layr0_core::group::GroupSession;"),
        "src/lib.rs must keep a compile_fail doctest that names GroupSession"
    );
}
