//! FIPS 204 ML-DSA-65 structural negative-vector suite & `Cargo.lock` regression fence.
//!
//! NIST ACVP test vectors miss several required FIPS 204 signature verification checks
//! (notably CVE-2026-24850: duplicate/non-strictly-increasing hint indices in
//! `HintBitUnpack`, FIPS 204 Algorithm 21). This suite exercises every required
//! Algorithm 8 (`ML-DSA.Verify_internal`) and Algorithm 21 (`HintBitUnpack`) check
//! against [`MlDsa65PublicKey::verify`] / [`MlDsa65PublicKey::verify_slice`] (`aws-lc-rs`):
//!
//! 1. **Dependency-tree guard (CVE-2026-24850):** inspects workspace `Cargo.lock` to
//!    verify `aws-lc-rs` is present and RustCrypto `ml-dsa` is absent or `>= 0.1.0-rc.4`.
//! 2. **Surgical FIPS 204 structural mutations** on both the deterministic C2SP
//!    `httpsig-pq` v1.0.1 ML-DSA-65 signature and a freshly generated hedged `aws-lc-rs`
//!    signature, asserting structural preconditions and verifying each mutation violates
//!    only the targeted invariant.
//! 3. **Curated C2SP Wycheproof ML-DSA-65 vectors** covering algebraically-valid-except-
//!    for-norm-check signatures (`||z||_inf == gamma1 - beta`), repeated/unsorted/overflowing
//!    hints, null-prefixed challenge hashes, and max/zero-poly hint boundaries.

use std::cmp::Ordering;
use std::path::Path;

use base64::prelude::*;

use layr0_core::error::ProofNetError;
use layr0_core::identity::mldsa::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};

// ---------------------------------------------------------------------------
// FIPS 204 ML-DSA-65 parameters (Table 1 & Table 2; lambda=192, k=6, l=5)
// ---------------------------------------------------------------------------

const C_TILDE_OFFSET: usize = 0;
const C_TILDE_LEN: usize = 48;

const ML_DSA_65_K: usize = 6;
const ML_DSA_65_L: usize = 5;
const POLY_DEGREE: usize = 256;
const Z_COEFF_COUNT: usize = ML_DSA_65_L * POLY_DEGREE; // 1,280

const Z_OFFSET: usize = C_TILDE_OFFSET + C_TILDE_LEN; // 48
const Z_LEN: usize = ML_DSA_65_L * 640; // 3,200 (20-bit little-endian packed)

const H_OFFSET: usize = Z_OFFSET + Z_LEN; // 3,248
const ML_DSA_65_OMEGA: usize = 55;
const H_LEN: usize = ML_DSA_65_OMEGA + ML_DSA_65_K; // 61

const ML_DSA_65_GAMMA1: u32 = 1 << 19; // 524,288
const ML_DSA_65_BETA: u32 = 196; // tau * eta = 49 * 4

/// Packed 20-bit representation `v = gamma1 - coeff in [0, 2^20 - 1]`.
/// Valid `|coeff| < gamma1 - beta` iff `v in [197, 1_048_379]`.
const Z_PACKED_MIN_VALID: u32 = ML_DSA_65_BETA + 1; // 197
const Z_PACKED_MAX_VALID: u32 = 2 * ML_DSA_65_GAMMA1 - ML_DSA_65_BETA - 1; // 1,048,379

/// Exact invalid boundary packed values:
/// - `v = 196`       => `coeff = +(gamma1 - beta)` (`|coeff| == gamma1 - beta`)
/// - `v = 1_048_380` => `coeff = -(gamma1 - beta)` (`|coeff| == gamma1 - beta`)
/// - `v = 0`         => `coeff = +gamma1`          (`|coeff| == gamma1`)
const Z_PACKED_POS_BOUNDARY: u32 = ML_DSA_65_BETA; // 196
const Z_PACKED_NEG_BOUNDARY: u32 = 2 * ML_DSA_65_GAMMA1 - ML_DSA_65_BETA; // 1,048,380
const Z_PACKED_GAMMA1: u32 = 0; // +gamma1

const _: () = {
    assert!(Z_OFFSET == 48);
    assert!(H_OFFSET == 3248);
    assert!(H_OFFSET + H_LEN == ML_DSA_65_SIG_LEN);
    assert!(Z_PACKED_MIN_VALID == 197);
    assert!(Z_PACKED_MAX_VALID == 1_048_379);
    assert!(Z_PACKED_POS_BOUNDARY == 196);
    assert!(Z_PACKED_NEG_BOUNDARY == 1_048_380);
};

// ---------------------------------------------------------------------------
// Section 1: Dependency-Tree Guard (CVE-2026-24850 Regression Fence)
// ---------------------------------------------------------------------------

/// Parse `(name, version)` pairs from every `[[package]]` table in a Cargo.lock string.
fn parse_cargo_lock_packages(lock_contents: &str) -> Vec<(String, String)> {
    let mut packages = Vec::new();
    let mut in_package = false;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;

    let flush = |packages: &mut Vec<(String, String)>,
                 name: &mut Option<String>,
                 version: &mut Option<String>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            packages.push((n, v));
        } else {
            *name = None;
            *version = None;
        }
    };

    for raw_line in lock_contents.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush(&mut packages, &mut cur_name, &mut cur_version);
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut packages, &mut cur_name, &mut cur_version);
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(val) = rest.strip_suffix('"') {
                cur_name = Some(val.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("version = \"") {
            if let Some(val) = rest.strip_suffix('"') {
                cur_version = Some(val.to_string());
            }
        }
    }
    flush(&mut packages, &mut cur_name, &mut cur_version);
    packages
}

/// Compare two SemVer 2.0.0 prerelease identifier strings (Section 11.4).
fn cmp_semver_prerelease(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();

    for (ap, bp) in a_parts.iter().zip(b_parts.iter()) {
        let a_num = ap.parse::<u64>().ok();
        let b_num = bp.parse::<u64>().ok();
        let ord = match (a_num, b_num) {
            (Some(an), Some(bn)) => an.cmp(&bn),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => ap.cmp(bp),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a_parts.len().cmp(&b_parts.len())
}

/// Returns `true` iff `version >= 0.1.0-rc.4` under SemVer 2.0.0 precedence.
///
/// Fails closed (`false`) on malformed version strings.
fn is_mldsa_version_at_least_0_1_0_rc4(version: &str) -> bool {
    let without_build = version.split('+').next().unwrap_or(version);
    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut nums = core.split('.');
    let (Some(maj), Some(min), Some(pat), None) = (
        nums.next().and_then(|s| s.parse::<u64>().ok()),
        nums.next().and_then(|s| s.parse::<u64>().ok()),
        nums.next().and_then(|s| s.parse::<u64>().ok()),
        nums.next(),
    ) else {
        return false;
    };

    match (maj, min, pat).cmp(&(0, 1, 0)) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => match prerelease {
            None => true, // 0.1.0 final > 0.1.0-rc.4
            Some(pre) => cmp_semver_prerelease(pre, "rc.4") != Ordering::Less,
        },
    }
}

/// CVE-2026-24850 regression fence:
///
/// RustCrypto `ml-dsa` versions prior to `0.1.0-rc.4` accepted duplicate/non-strictly-
/// increasing hint indices in `HintBitUnpack` (FIPS 204 Algorithm 21), allowing signature
/// malleability / malformed signatures to pass verification. `layr0-core` uses `aws-lc-rs`
/// as its sole ML-DSA verifier; this guard fails CI immediately if a vulnerable RustCrypto
/// `ml-dsa` (< `0.1.0-rc.4`) is ever pulled into the workspace dependency graph directly
/// or transitively.
#[test]
fn cargo_lock_guards_against_vulnerable_rustcrypto_mldsa() {
    let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let contents = std::fs::read_to_string(&lock_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", lock_path.display()));
    let packages = parse_cargo_lock_packages(&contents);
    assert!(
        !packages.is_empty(),
        "Cargo.lock parser returned zero packages — lockfile format changed?"
    );

    // Confirm aws-lc-rs is actually present in the parsed workspace lockfile so this
    // check cannot vacuously pass on an empty/broken parse.
    assert!(
        packages.iter().any(|(name, _)| name == "aws-lc-rs"),
        "expected aws-lc-rs (sole ML-DSA-65 verifier) in workspace Cargo.lock"
    );

    // RustCrypto `ml-dsa` must be absent, or if ever pulled in transitively, >= 0.1.0-rc.4
    // (CVE-2026-24850 fix).
    let vulnerable: Vec<(&str, &str)> = packages
        .iter()
        .filter(|(name, version)| name == "ml-dsa" && !is_mldsa_version_at_least_0_1_0_rc4(version))
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();

    assert!(
        vulnerable.is_empty(),
        "CVE-2026-24850 regression: vulnerable RustCrypto ml-dsa package(s) in Cargo.lock \
         (must be absent or >= 0.1.0-rc.4): {vulnerable:?}"
    );
}

#[test]
fn cargo_lock_guard_semver_and_parser_unit_checks() {
    // Vulnerable (< 0.1.0-rc.4) or malformed versions must be rejected.
    for bad in [
        "0.0.1",
        "0.0.4",
        "0.1.0-alpha.1",
        "0.1.0-pre.9",
        "0.1.0-rc",
        "0.1.0-rc.0",
        "0.1.0-rc.1",
        "0.1.0-rc.3",
        "0.1.0-rc.3+meta",
        "not-a-semver",
    ] {
        assert!(
            !is_mldsa_version_at_least_0_1_0_rc4(bad),
            "expected {bad} to be rejected as < 0.1.0-rc.4"
        );
    }

    // Patched (>= 0.1.0-rc.4) versions must be accepted.
    for good in [
        "0.1.0-rc.4",
        "0.1.0-rc.4+build.1",
        "0.1.0-rc.5",
        "0.1.0-rc.10",
        "0.1.0",
        "0.1.1",
        "0.2.0",
        "1.0.0",
    ] {
        assert!(
            is_mldsa_version_at_least_0_1_0_rc4(good),
            "expected {good} to be accepted as >= 0.1.0-rc.4"
        );
    }

    let synthetic = r#"
version = 4

[[package]]
name = "aws-lc-rs"
version = "1.19.0"

[[package]]
name = "ml-dsa"
version = "0.1.0-rc.3"

[metadata]
name = "ignored"
version = "0.0.0"
"#;
    let parsed = parse_cargo_lock_packages(synthetic);
    assert_eq!(
        parsed,
        vec![
            ("aws-lc-rs".to_string(), "1.19.0".to_string()),
            ("ml-dsa".to_string(), "0.1.0-rc.3".to_string()),
        ]
    );
    assert!(!is_mldsa_version_at_least_0_1_0_rc4(&parsed[1].1));
}

// ---------------------------------------------------------------------------
// Section 2: FIPS 204 Algorithm 8 / Algorithm 21 Structural Helpers
// ---------------------------------------------------------------------------

fn get_z_packed(sig: &[u8; ML_DSA_65_SIG_LEN], coeff_idx: usize) -> u32 {
    assert!(coeff_idx < Z_COEFF_COUNT);
    let bit_off = coeff_idx * 20;
    let byte_off = Z_OFFSET + bit_off / 8;
    let shift = bit_off % 8;
    let raw = u32::from(sig[byte_off])
        | (u32::from(sig[byte_off + 1]) << 8)
        | (u32::from(sig[byte_off + 2]) << 16);
    (raw >> shift) & 0xF_FFFF
}

fn set_z_packed(sig: &mut [u8; ML_DSA_65_SIG_LEN], coeff_idx: usize, val: u32) {
    assert!(coeff_idx < Z_COEFF_COUNT);
    assert!(val <= 0xF_FFFF);
    let bit_off = coeff_idx * 20;
    let byte_off = Z_OFFSET + bit_off / 8;
    let shift = bit_off % 8;
    let mut raw = u32::from(sig[byte_off])
        | (u32::from(sig[byte_off + 1]) << 8)
        | (u32::from(sig[byte_off + 2]) << 16);
    raw &= !(0xF_FFFF << shift);
    raw |= val << shift;
    sig[byte_off] = (raw & 0xFF) as u8;
    sig[byte_off + 1] = ((raw >> 8) & 0xFF) as u8;
    sig[byte_off + 2] = ((raw >> 16) & 0xFF) as u8;
}

fn hint_slice(sig: &[u8; ML_DSA_65_SIG_LEN]) -> &[u8] {
    &sig[H_OFFSET..H_OFFSET + H_LEN]
}

fn hint_slice_mut(sig: &mut [u8; ML_DSA_65_SIG_LEN]) -> &mut [u8] {
    &mut sig[H_OFFSET..H_OFFSET + H_LEN]
}

fn hint_ends(sig: &[u8; ML_DSA_65_SIG_LEN]) -> [u8; ML_DSA_65_K] {
    let h = hint_slice(sig);
    let mut ends = [0u8; ML_DSA_65_K];
    ends.copy_from_slice(&h[ML_DSA_65_OMEGA..H_LEN]);
    ends
}

fn z_norm_valid(sig: &[u8; ML_DSA_65_SIG_LEN]) -> bool {
    (0..Z_COEFF_COUNT).all(|i| {
        let v = get_z_packed(sig, i);
        (Z_PACKED_MIN_VALID..=Z_PACKED_MAX_VALID).contains(&v)
    })
}

fn hint_offsets_monotonic_and_bounded(sig: &[u8; ML_DSA_65_SIG_LEN]) -> bool {
    let ends = hint_ends(sig);
    let mut prev = 0u8;
    for &end in &ends {
        if end < prev || usize::from(end) > ML_DSA_65_OMEGA {
            return false;
        }
        prev = end;
    }
    true
}

fn hint_indices_strictly_increasing(sig: &[u8; ML_DSA_65_SIG_LEN]) -> bool {
    if !hint_offsets_monotonic_and_bounded(sig) {
        return false;
    }
    let h = hint_slice(sig);
    let ends = hint_ends(sig);
    let mut start = 0usize;
    for &end_u8 in &ends {
        let end = usize::from(end_u8);
        if h[start..end].windows(2).any(|w| w[1] <= w[0]) {
            return false;
        }
        start = end;
    }
    true
}

fn hint_unused_slots_zero(sig: &[u8; ML_DSA_65_SIG_LEN]) -> bool {
    if !hint_offsets_monotonic_and_bounded(sig) {
        return false;
    }
    let h = hint_slice(sig);
    let total = usize::from(hint_ends(sig)[ML_DSA_65_K - 1]);
    h[total..ML_DSA_65_OMEGA].iter().all(|&b| b == 0)
}

fn assert_all_structural_invariants_valid(sig: &[u8; ML_DSA_65_SIG_LEN]) {
    assert!(z_norm_valid(sig), "expected ||z||_inf < gamma1 - beta");
    assert!(
        hint_offsets_monotonic_and_bounded(sig),
        "expected monotonic hint end offsets <= omega"
    );
    assert!(
        hint_indices_strictly_increasing(sig),
        "expected strictly increasing hint indices in every polynomial"
    );
    assert!(
        hint_unused_slots_zero(sig),
        "expected zero bytes in unused hint slots h[end[5]..55]"
    );
}

/// Find the first polynomial index `p` with at least 2 hints, returning `(p, start, end)`.
fn find_poly_with_at_least_two_hints(
    sig: &[u8; ML_DSA_65_SIG_LEN],
) -> Option<(usize, usize, usize)> {
    let ends = hint_ends(sig);
    let mut start = 0usize;
    for (p, &end_u8) in ends.iter().enumerate() {
        let end = usize::from(end_u8);
        if end.saturating_sub(start) >= 2 {
            return Some((p, start, end));
        }
        start = end;
    }
    None
}

/// Find a polynomial `i >= 1` where `end[i-1] > 0`, so setting `end[i] = end[i-1] - 1`
/// produces a non-monotonic offset pair without underflow.
fn find_monotonic_break_target(sig: &[u8; ML_DSA_65_SIG_LEN]) -> Option<usize> {
    let ends = hint_ends(sig);
    (1..ML_DSA_65_K).find(|&i| ends[i - 1] > 0)
}

fn assert_sig_rejected(
    pk: &MlDsa65PublicKey,
    msg: &[u8],
    mutated: &[u8; ML_DSA_65_SIG_LEN],
    label: &str,
) {
    let parsed = MlDsa65Signature::from_bytes(mutated).expect("wire-sized 3,309 B signature");
    assert!(
        !pk.verify(msg, &parsed),
        "{label}: MlDsa65PublicKey::verify unexpectedly accepted invalid signature"
    );
    assert!(
        pk.verify_slice(msg, mutated).is_err(),
        "{label}: MlDsa65PublicKey::verify_slice unexpectedly accepted invalid signature"
    );
}

/// Exercise all 10 FIPS 204 Algorithm 8 / Algorithm 21 structural negative checks on a
/// known-valid `(pk, msg, sig)` tuple.
fn run_fips204_structural_negative_suite(
    label: &str,
    pk: &MlDsa65PublicKey,
    msg: &[u8],
    base_sig: &[u8; ML_DSA_65_SIG_LEN],
) {
    // 1. Control (positive): unmutated signature passes verification & structural checks.
    assert_all_structural_invariants_valid(base_sig);
    let base_parsed = MlDsa65Signature::from_bytes(base_sig).expect("base sig");
    assert!(
        pk.verify(msg, &base_parsed),
        "{label}: control signature failed verify"
    );
    assert!(
        pk.verify_slice(msg, base_sig).is_ok(),
        "{label}: control signature failed verify_slice"
    );

    // Preconditions so every surgical mutation below is well-defined and isolated:
    let ends = hint_ends(base_sig);
    let total_hints = usize::from(ends[ML_DSA_65_K - 1]);
    assert!(
        total_hints < ML_DSA_65_OMEGA,
        "{label}: precondition failed — expected end[5] < 55, got {total_hints}"
    );
    let (_poly_idx, poly_start, poly_end) = find_poly_with_at_least_two_hints(base_sig)
        .unwrap_or_else(|| panic!("{label}: precondition failed — no polynomial with >= 2 hints"));
    assert!(poly_end - poly_start >= 2);
    let mono_target = find_monotonic_break_target(base_sig)
        .unwrap_or_else(|| panic!("{label}: precondition failed — no end[i-1] > 0 for i >= 1"));

    // 2. CVE-2026-24850: duplicate hint index `h[j] == h[j-1]` within one polynomial
    //    (monotonically non-decreasing `<=`, violating FIPS 204 strict `<`).
    {
        let mut s = *base_sig;
        let h = hint_slice_mut(&mut s);
        let j = poly_start + 1;
        assert!(
            h[j] > h[j - 1],
            "{label}: base hints not strictly increasing"
        );
        h[j] = h[j - 1];
        assert!(z_norm_valid(&s));
        assert!(hint_offsets_monotonic_and_bounded(&s));
        assert!(hint_unused_slots_zero(&s));
        assert!(
            !hint_indices_strictly_increasing(&s),
            "duplicate hint must violate strict `<`"
        );
        assert_sig_rejected(
            pk,
            msg,
            &s,
            &format!("{label}/duplicate-hint-cve-2026-24850"),
        );
    }

    // 3. Unsorted / decreasing hint index (`h[j] < h[j-1]`): swap two indices in one poly.
    {
        let mut s = *base_sig;
        let h = hint_slice_mut(&mut s);
        h.swap(poly_start, poly_start + 1);
        assert!(z_norm_valid(&s));
        assert!(hint_offsets_monotonic_and_bounded(&s));
        assert!(hint_unused_slots_zero(&s));
        assert!(!hint_indices_strictly_increasing(&s));
        assert_sig_rejected(pk, msg, &s, &format!("{label}/unsorted-hint-indices"));
    }

    // 4. Nonzero unused hint slot (`h[end[5]] = 0x01` and `h[54] = 0xff`).
    for (slot, val, tag) in [
        (total_hints, 0x01u8, "first-unused-slot-0x01"),
        (ML_DSA_65_OMEGA - 1, 0xffu8, "last-unused-slot-0xff"),
    ] {
        let mut s = *base_sig;
        hint_slice_mut(&mut s)[slot] = val;
        assert!(z_norm_valid(&s));
        assert!(hint_offsets_monotonic_and_bounded(&s));
        assert!(hint_indices_strictly_increasing(&s));
        assert!(!hint_unused_slots_zero(&s));
        assert_sig_rejected(pk, msg, &s, &format!("{label}/nonzero-unused-hint-{tag}"));
    }

    // 5. Hint count exceeds omega = 55 (`h[60] = 56` and `h[60] = 255`).
    for bad_total in [56u8, 255u8] {
        let mut s = *base_sig;
        hint_slice_mut(&mut s)[ML_DSA_65_OMEGA + ML_DSA_65_K - 1] = bad_total;
        assert!(z_norm_valid(&s));
        assert!(!hint_offsets_monotonic_and_bounded(&s));
        assert_sig_rejected(
            pk,
            msg,
            &s,
            &format!("{label}/hint-count-exceeds-omega-{bad_total}"),
        );
    }

    // 6. Non-monotonic cumulative polynomial end offsets (`end[i] < end[i-1]`).
    {
        let mut s = *base_sig;
        let prev_end = ends[mono_target - 1];
        hint_slice_mut(&mut s)[ML_DSA_65_OMEGA + mono_target] = prev_end - 1;
        assert!(z_norm_valid(&s));
        assert!(!hint_offsets_monotonic_and_bounded(&s));
        assert_sig_rejected(pk, msg, &s, &format!("{label}/non-monotonic-hint-ends"));
    }

    // 7. ||z||_inf >= gamma1 - beta exact boundary violations (both even and odd 20-bit lanes):
    //    - v = 196       (`+(gamma1 - beta)`)
    //    - v = 1_048_380 (`-(gamma1 - beta)`)
    //    - v = 0         (`+gamma1`)
    for coeff_idx in [0usize, 1usize] {
        for (bad_val, tag) in [
            (Z_PACKED_POS_BOUNDARY, "pos-boundary-196"),
            (Z_PACKED_NEG_BOUNDARY, "neg-boundary-1048380"),
            (Z_PACKED_GAMMA1, "gamma1-0"),
        ] {
            let mut s = *base_sig;
            set_z_packed(&mut s, coeff_idx, bad_val);
            assert_eq!(get_z_packed(&s, coeff_idx), bad_val);
            // Confirm surgical isolation: every other z coeff and all hints are untouched.
            for other in 0..Z_COEFF_COUNT {
                if other != coeff_idx {
                    assert_eq!(
                        get_z_packed(&s, other),
                        get_z_packed(base_sig, other),
                        "20-bit packer clobbered neighbor coeff {other}"
                    );
                }
            }
            assert!(!z_norm_valid(&s));
            assert!(hint_offsets_monotonic_and_bounded(&s));
            assert!(hint_indices_strictly_increasing(&s));
            assert!(hint_unused_slots_zero(&s));
            assert_sig_rejected(
                pk,
                msg,
                &s,
                &format!("{label}/z-norm-violation-idx{coeff_idx}-{tag}"),
            );
        }
    }

    // 8. Commitment hash c_tilde 1-bit flip (`sig[0]` and `sig[47]`).
    for idx in [0usize, C_TILDE_LEN - 1] {
        let mut s = *base_sig;
        s[idx] ^= 0x01;
        assert_all_structural_invariants_valid(&s);
        assert_sig_rejected(pk, msg, &s, &format!("{label}/c-tilde-bitflip-{idx}"));
    }

    // 9. In-range z coefficient +1 mutation (norm check still passes; algebraic w'_1 / c'_tilde catches it).
    for coeff_idx in [0usize, 1usize] {
        let mut s = *base_sig;
        let orig = get_z_packed(&s, coeff_idx);
        let mutated = if orig < Z_PACKED_MAX_VALID {
            orig + 1
        } else {
            orig - 1
        };
        assert!(
            (Z_PACKED_MIN_VALID..=Z_PACKED_MAX_VALID).contains(&mutated),
            "mutated z coeff must stay strictly inside [197, 1_048_379]"
        );
        set_z_packed(&mut s, coeff_idx, mutated);
        assert_all_structural_invariants_valid(&s);
        assert_sig_rejected(
            pk,
            msg,
            &s,
            &format!("{label}/z-in-range-delta1-idx{coeff_idx}"),
        );
    }

    // 10. Length / zeroed / wrong-message / wrong-pk checks.
    assert!(matches!(
        MlDsa65Signature::from_bytes(&base_sig[..ML_DSA_65_SIG_LEN - 1]),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 3308
        })
    ));
    assert!(matches!(
        pk.verify_slice(msg, &base_sig[..ML_DSA_65_SIG_LEN - 1]),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 3308
        })
    ));
    let mut extended = base_sig.to_vec();
    extended.push(0x00);
    assert!(matches!(
        MlDsa65Signature::from_bytes(&extended),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 3310
        })
    ));
    assert!(matches!(
        pk.verify_slice(msg, &extended),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 3310
        })
    ));

    // All-zero 3,309-byte signature.
    let zero_sig = [0u8; ML_DSA_65_SIG_LEN];
    assert_sig_rejected(pk, msg, &zero_sig, &format!("{label}/all-zero-sig"));

    // Public key length boundaries (1,951 B and 1,953 B).
    let pk_bytes = pk.as_bytes();
    assert!(MlDsa65PublicKey::from_bytes(&pk_bytes[..ML_DSA_65_PK_LEN - 1]).is_err());
    let mut long_pk = pk_bytes.to_vec();
    long_pk.push(0x00);
    assert!(MlDsa65PublicKey::from_bytes(&long_pk).is_err());

    // Mutated message (1-bit flip, plus trailing byte).
    let mut flipped_msg = msg.to_vec();
    if let Some(first) = flipped_msg.first_mut() {
        *first ^= 0x01;
    } else {
        flipped_msg.push(0x01);
    }
    assert!(!pk.verify(&flipped_msg, &base_parsed));
    assert!(pk.verify_slice(&flipped_msg, base_sig).is_err());

    let mut extended_msg = msg.to_vec();
    extended_msg.push(0x00);
    assert!(!pk.verify(&extended_msg, &base_parsed));
    assert!(pk.verify_slice(&extended_msg, base_sig).is_err());

    // Wrong public key.
    let wrong_kp = MlDsa65KeyPair::generate().expect("generate wrong keypair");
    assert_ne!(wrong_kp.public_key(), pk);
    assert!(!wrong_kp.public_key().verify(msg, &base_parsed));
    assert!(wrong_kp.public_key().verify_slice(msg, base_sig).is_err());
}

// ---------------------------------------------------------------------------
// Test entrypoints: C2SP deterministic vector + live hedged aws-lc-rs sig
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct C2spGoldenFile {
    vector: C2spVector,
}

#[derive(serde::Deserialize)]
struct C2spVector {
    public_key_base64: String,
    signature_base_base64: String,
    deterministic_signature_base64: String,
}

#[test]
fn fips204_structural_negative_vectors_on_c2sp_deterministic_sig() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/c2sp_httpsig_pq_mldsa65.json");
    let raw = std::fs::read_to_string(&path).expect("read c2sp_httpsig_pq_mldsa65.json");
    let file: C2spGoldenFile = serde_json::from_str(&raw).expect("parse c2sp json");

    let pk_bytes = BASE64_STANDARD
        .decode(&file.vector.public_key_base64)
        .expect("decode pk");
    let msg = BASE64_STANDARD
        .decode(&file.vector.signature_base_base64)
        .expect("decode msg");
    let sig_bytes = BASE64_STANDARD
        .decode(&file.vector.deterministic_signature_base64)
        .expect("decode sig");

    let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).expect("parse pk");
    let sig_arr: [u8; ML_DSA_65_SIG_LEN] = sig_bytes.try_into().expect("3309-byte sig");

    // Pin the exact observed C2SP hint layout so any future fixture drift is caught loudly:
    // ends = [2, 8, 14, 21, 31, 38] -> total = 38 < 55, every poly has >= 2 hints.
    assert_eq!(hint_ends(&sig_arr), [2, 8, 14, 21, 31, 38]);

    run_fips204_structural_negative_suite("c2sp-deterministic", &pk, &msg, &sig_arr);
}

#[test]
fn fips204_structural_negative_vectors_on_live_hedged_aws_lc_sig() {
    let kp = MlDsa65KeyPair::generate().expect("generate ML-DSA-65 keypair");
    let msg = b"fips204-mldsa65-structural-negative-live-hedged-check";

    // Loop until a fresh hedged aws-lc-rs signature satisfies our surgical preconditions:
    // total hints < 55, at least one poly with >= 2 hints, and at least one i >= 1 with end[i-1] > 0.
    let sig = (0..64)
        .find_map(|_| {
            let candidate = kp.sign(msg).expect("hedged sign");
            let bytes = candidate.as_bytes();
            let total = usize::from(hint_ends(bytes)[ML_DSA_65_K - 1]);
            if total < ML_DSA_65_OMEGA
                && find_poly_with_at_least_two_hints(bytes).is_some()
                && find_monotonic_break_target(bytes).is_some()
            {
                Some(*bytes)
            } else {
                None
            }
        })
        .expect("failed to obtain live hedged ML-DSA-65 signature meeting hint preconditions in 64 tries");

    run_fips204_structural_negative_suite("live-hedged-aws-lc", kp.public_key(), msg, &sig);
}

// ---------------------------------------------------------------------------
// Section 3: Curated C2SP Wycheproof ML-DSA-65 Negative & Boundary Vectors
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct WycheproofCuratedFile {
    commit: String,
    algorithm: String,
    test_groups: Vec<WycheproofGroup>,
}

#[derive(serde::Deserialize)]
struct WycheproofGroup {
    public_key_base64: String,
    tests: Vec<WycheproofCase>,
}

#[derive(serde::Deserialize)]
struct WycheproofCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    comment: String,
    result: String,
    msg_base64: String,
    sig_base64: String,
}

#[test]
fn c2sp_wycheproof_curated_mldsa65_vectors() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/wycheproof_mldsa65_curated.json");
    let raw = std::fs::read_to_string(&path).expect("read wycheproof_mldsa65_curated.json");
    let file: WycheproofCuratedFile = serde_json::from_str(&raw).expect("parse wycheproof json");

    assert_eq!(file.algorithm, "ML-DSA-65");
    assert_eq!(file.commit.len(), 40);

    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for group in &file.test_groups {
        let pk_bytes = BASE64_STANDARD
            .decode(&group.public_key_base64)
            .expect("decode wycheproof pk");
        let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).expect("parse wycheproof pk");

        for tc in &group.tests {
            let msg = BASE64_STANDARD
                .decode(&tc.msg_base64)
                .expect("decode wycheproof msg");
            let sig_bytes = BASE64_STANDARD
                .decode(&tc.sig_base64)
                .expect("decode wycheproof sig");
            let sig = MlDsa65Signature::from_bytes(&sig_bytes).expect("3309-byte wycheproof sig");

            match tc.result.as_str() {
                "valid" => {
                    valid_count += 1;
                    assert!(
                        pk.verify(&msg, &sig),
                        "Wycheproof tcId={} ({}) unexpectedly failed verify",
                        tc.tc_id,
                        tc.comment
                    );
                    assert!(
                        pk.verify_slice(&msg, &sig_bytes).is_ok(),
                        "Wycheproof tcId={} ({}) unexpectedly failed verify_slice",
                        tc.tc_id,
                        tc.comment
                    );
                }
                "invalid" => {
                    invalid_count += 1;
                    assert!(
                        !pk.verify(&msg, &sig),
                        "Wycheproof tcId={} ({}) unexpectedly PASSED verify",
                        tc.tc_id,
                        tc.comment
                    );
                    assert!(
                        pk.verify_slice(&msg, &sig_bytes).is_err(),
                        "Wycheproof tcId={} ({}) unexpectedly PASSED verify_slice",
                        tc.tc_id,
                        tc.comment
                    );
                }
                other => panic!(
                    "unexpected Wycheproof result {other:?} for tcId={}",
                    tc.tc_id
                ),
            }
        }
    }

    assert_eq!(
        valid_count, 3,
        "expected 3 valid Wycheproof boundary controls"
    );
    assert_eq!(
        invalid_count, 10,
        "expected 10 invalid Wycheproof negative vectors"
    );
}
