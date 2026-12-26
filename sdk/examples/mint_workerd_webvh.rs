//! Mint a `did:webvh` identity whose private keys Cloudflare `workerd` can import.
//!
//! `workerd` imports ML-KEM-768 private keys only as the 64-byte FIPS 203 seed, and
//! `aws-lc-rs` 1.19 can neither generate from nor export that seed: it exposes only the
//! 2,400-byte expanded key. So generate the ML-KEM-768 pair in `workerd` itself (with the
//! `webcrypto_modern_algorithms` compatibility flag) and pass in only the public key:
//!
//! ```js
//! const kp = await crypto.subtle.generateKey(
//!   "ML-KEM-768", true, ["encapsulateBits", "decapsulateBits"]);
//! const seed = await crypto.subtle.exportKey("raw-seed", kp.privateKey);  //    64 B, private
//! const pub = await crypto.subtle.exportKey("raw-public", kp.publicKey);  // 1,184 B, public
//! ```
//!
//! ```sh
//! cargo run -p layr0-sdk --example mint_workerd_webvh -- \
//!   --host directory.example --path agents/alice \
//!   --mlkem768-pub-b64 "$PUB_B64" \
//!   --version-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
//!   --out-dir ./minted
//! ```
//!
//! Writes two files to `--out-dir`, which must not exist yet:
//! - `did.jsonl`: the signed public log, with `#mlkem768` in `keyAgreement`.
//! - `private.json` (mode 0600): the 32-byte ML-DSA-65 seed (`raw-seed`), the 32-byte X25519
//!   scalar, and `next_update_key`, the Ed25519 seed that signs the next log entry. Move these
//!   to a secret store and delete the file. The Worker never needs `next_update_key`.
//!
//! The first update key signs the genesis entry and is then discarded. Only public values
//! are printed.

use std::error::Error;
use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::path::Path;

use base64::prelude::*;
use layr0_core::crypto::pq::ML_KEM_768_EK_LEN;
use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::webvh::PreRotatedUpdateKey;
use zeroize::Zeroizing;

const USAGE: &str = "usage: mint_workerd_webvh --host HOST [--path a/b] \
    --mlkem768-pub-b64 B64 --version-time YYYY-MM-DDTHH:MM:SSZ --out-dir DIR";

fn main() -> Result<(), Box<dyn Error>> {
    let (mut host, mut path, mut mlkem_b64, mut version_time, mut out_dir) =
        (None, None, None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let slot = match flag.as_str() {
            "--host" => &mut host,
            "--path" => &mut path,
            "--mlkem768-pub-b64" => &mut mlkem_b64,
            "--version-time" => &mut version_time,
            "--out-dir" => &mut out_dir,
            _ => return Err(format!("unknown argument {flag}\n{USAGE}").into()),
        };
        *slot = Some(args.next().ok_or(USAGE)?);
    }
    let host = host.ok_or(USAGE)?;
    let path = path.unwrap_or_default();
    let version_time = version_time.ok_or(USAGE)?;
    let out_dir = out_dir.ok_or(USAGE)?;
    let mlkem768_pub: [u8; ML_KEM_768_EK_LEN] = BASE64_STANDARD
        .decode(mlkem_b64.ok_or(USAGE)?.trim())?
        .try_into()
        .map_err(|v: Vec<u8>| {
            format!(
                "ML-KEM-768 public key must be {ML_KEM_768_EK_LEN} bytes, got {}",
                v.len()
            )
        })?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let next_update = SigningIdentity::generate();
    let next_update_b64 = Zeroizing::new(next_update.signing_key_base64());
    let identity = IdentityV2::create_with_keys_and_mlkem(
        &host,
        &segments,
        MlDsa65KeyPair::generate()?,
        IdentityKeypair::generate(),
        Some(&mlkem768_pub),
        None,
        PreRotatedUpdateKey::generate(),
        PreRotatedUpdateKey::from_signing_identity(next_update),
        &version_time,
    )?;

    let mldsa65_b64 = Zeroizing::new(BASE64_STANDARD.encode(*identity.mldsa65().seed_bytes()));
    let x25519_b64 = Zeroizing::new(identity.x25519().private_key_base64());
    let private = Zeroizing::new(format!(
        "{{\n  \"did\": {},\n  \"mldsa65_seed_b64\": \"{}\",\n  \
         \"x25519_scalar_b64\": \"{}\",\n  \"next_update_key_b64\": \"{}\"\n}}\n",
        serde_json::to_string(identity.did())?,
        *mldsa65_b64,
        *x25519_b64,
        *next_update_b64,
    ));

    let out_dir = Path::new(&out_dir);
    let mut dir = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(out_dir)?;
    write_new(&out_dir.join("private.json"), private.as_bytes(), 0o600)?;
    write_new(
        &out_dir.join("did.jsonl"),
        identity.did_jsonl()?.as_bytes(),
        0o644,
    )?;

    println!("did={}", identity.did());
    println!("kid={}", identity.key_id().to_base58());
    println!("wrote did.jsonl and private.json to {}", out_dir.display());
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)?.write_all(bytes)
}
