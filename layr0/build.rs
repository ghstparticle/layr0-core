//! Build script for `layr0` (KTD9 / R18).
//!
//! Compiles and statically links `macos-se/LAYR0SE.swift` ONLY when targeting
//! macOS (`CARGO_CFG_TARGET_OS == "macos"`). Linux and other non-macOS builds
//! NEVER invoke `swiftc` and require no Swift toolchain.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=macos-se/LAYR0SE.swift");
    emit_build_version();

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let swift_src = manifest_dir.join("macos-se/LAYR0SE.swift");
    let lib_path = out_dir.join("liblayr0_se.a");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "aarch64".to_string());
    let swift_target = match target_arch.as_str() {
        "aarch64" => "arm64-apple-macos13.0",
        "x86_64" => "x86_64-apple-macos13.0",
        other => panic!("unsupported macOS target architecture for LAYR0SE.swift: {other}"),
    };

    let mut cmd = Command::new("swiftc");
    cmd.args([
        "-emit-library",
        "-static",
        "-O",
        "-parse-as-library",
        "-module-name",
        "LAYR0SE",
        "-target",
        swift_target,
        "-o",
    ])
    .arg(&lib_path)
    .arg(&swift_src);

    let status = cmd
        .status()
        .expect("failed to invoke `swiftc` while building macOS Secure Enclave shim");
    assert!(
        status.success(),
        "swiftc failed compiling {} (exit status: {status})",
        swift_src.display()
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=layr0_se");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=CryptoKit");
    println!("cargo:rustc-link-lib=framework=Security");

    // Link macOS Swift runtime search paths so Swift stdlib/compatibility symbols resolve cleanly.
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");

    if let Ok(output) = Command::new("xcrun").args(["--show-sdk-path"]).output() {
        if output.status.success() {
            let sdk = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !sdk.is_empty() {
                println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
            }
        }
    }

    // Locate toolchain Swift compatibility static libraries (libswiftCompatibility*.a)
    // alongside `swiftc` so older deployment targets link cleanly without runtime issues.
    if let Ok(output) = Command::new("xcrun").args(["--find", "swiftc"]).output() {
        if output.status.success() {
            let swiftc_path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
            if let Some(toolchain_usr) = swiftc_path.parent().and_then(|p| p.parent()) {
                let swift_macosx = toolchain_usr.join("lib/swift/macosx");
                if swift_macosx.is_dir() {
                    println!("cargo:rustc-link-search=native={}", swift_macosx.display());
                }
            }
        }
    }
}

/// Embed the short git commit SHA into `layr0 --version` when building inside a
/// git checkout (or when `LAYR0_GIT_SHA` is supplied). Gracefully omits the SHA
/// when building from a crates.io tarball or detached archive without `.git` or
/// `git` installed, and never fails the build.
fn emit_build_version() {
    println!("cargo:rerun-if-env-changed=LAYR0_GIT_SHA");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_default();

    let sha = match env::var("LAYR0_GIT_SHA") {
        Ok(raw) => sanitize_git_sha(&raw).unwrap_or_default(),
        Err(_) => detect_git_sha(&manifest_dir).unwrap_or_default(),
    };

    let cli_version = if sha.is_empty() {
        pkg_version
    } else {
        format!("{pkg_version} ({sha})")
    };

    println!("cargo:rustc-env=LAYR0_BUILD_GIT_SHA={sha}");
    println!("cargo:rustc-env=LAYR0_CLI_VERSION={cli_version}");
}

fn sanitize_git_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 40
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn detect_git_sha(manifest_dir: &Path) -> Option<String> {
    let git_dir = find_git_dir(manifest_dir)?;
    emit_git_rerun_directives(&git_dir);

    let output = Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .current_dir(manifest_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    sanitize_git_sha(&raw)
}

/// Locate the `.git` directory for `manifest_dir` (checking `manifest_dir` and
/// its parent workspace root, supporting both regular `.git/` directories and
/// worktree `.git` gitdir pointer files).
fn find_git_dir(manifest_dir: &Path) -> Option<PathBuf> {
    let candidates = [Some(manifest_dir), manifest_dir.parent()];
    for root in candidates.into_iter().flatten() {
        let dot_git = root.join(".git");
        if dot_git.is_dir() {
            return Some(dot_git);
        }
        if dot_git.is_file() {
            let contents = fs::read_to_string(&dot_git).ok()?;
            let gitdir = contents.trim().strip_prefix("gitdir:")?.trim();
            let resolved = PathBuf::from(gitdir);
            let resolved = if resolved.is_absolute() {
                resolved
            } else {
                root.join(resolved)
            };
            if resolved.is_dir() {
                return Some(resolved);
            }
        }
    }
    None
}

fn emit_git_rerun_directives(git_dir: &Path) {
    let head_path = git_dir.join("HEAD");
    if !head_path.is_file() {
        return;
    }
    println!("cargo:rerun-if-changed={}", head_path.display());

    let Ok(head_contents) = fs::read_to_string(&head_path) else {
        return;
    };
    let Some(ref_name) = head_contents.trim().strip_prefix("ref:").map(str::trim) else {
        return;
    };
    if ref_name.is_empty() || ref_name.contains("..") {
        return;
    }

    // In linked worktrees, branch refs may live under commondir rather than git_dir.
    let common_dir = fs::read_to_string(git_dir.join("commondir"))
        .ok()
        .map(|s| {
            let p = PathBuf::from(s.trim());
            if p.is_absolute() {
                p
            } else {
                git_dir.join(p)
            }
        })
        .unwrap_or_else(|| git_dir.to_path_buf());

    // Always watch the loose branch ref under common_dir (even when currently packed
    // and absent on disk) so the first commit after `git pack-refs` triggers a rebuild.
    let common_ref = common_dir.join(ref_name);
    println!("cargo:rerun-if-changed={}", common_ref.display());

    let git_ref = git_dir.join(ref_name);
    if git_ref != common_ref && git_ref.is_file() {
        println!("cargo:rerun-if-changed={}", git_ref.display());
    }

    let packed_refs = common_dir.join("packed-refs");
    if packed_refs.is_file() {
        println!("cargo:rerun-if-changed={}", packed_refs.display());
    }
}
