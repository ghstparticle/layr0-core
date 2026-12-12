//! Build script for `layr0` (KTD9 / R18).
//!
//! Compiles and statically links `macos-se/LAYR0SE.swift` ONLY when targeting
//! macOS (`CARGO_CFG_TARGET_OS == "macos"`). Linux and other non-macOS builds
//! NEVER invoke `swiftc` and require no Swift toolchain.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=macos-se/LAYR0SE.swift");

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
