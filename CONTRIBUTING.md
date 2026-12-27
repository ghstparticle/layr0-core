# Contributing to `layr0-core`

## Requirements

- **Rust MSRV:** `1.86` (workspace floor in [`Cargo.toml`](Cargo.toml); CI checks `1.86.0` and rejects `1.84.0`).
- **Tools:** `rustfmt`, `clippy`, `cargo-deny` (optional locally, enforced in CI), and `bun` or `npm` for the cross-runtime `workerd` harness.

## Local Verification

Run these before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace -- -D warnings
cargo test --workspace --locked   # or, as CI does: cargo nextest run --workspace && cargo test --workspace --doc
cargo deny check
```

When touching ML-DSA-65, COSE, RFC 9421, or MultiMail v2 verification, also run the bidirectional Rust / Cloudflare `workerd` (and macOS Secure Enclave) differential harness:

```sh
bash tests/xruntime/run.sh
```

When touching `layr0` CLI subcommands, `layr0-mcp` tools, `layr0/install.sh`, or `SKILL.md`, run the sync check:

```sh
python3 scripts/tests/test_skill_md_sync.py
```

CI runs the tests with [`cargo-nextest`](https://nexte.st), which starts a separate process for each test. A test must not depend on setup done by another test, and a `static` lock does not serialize tests there.

## Wire Compatibility & Protected Vectors

Deployed clients cannot be force-upgraded, so wire formats and cross-language encodings are frozen contracts:

- **`tests/golden/`**: Wire v1/v2 packets, UCAN/envelope CBOR, ML-KEM-768 KATs, and C2SP `httpsig-pq` conformance vectors.
- **`sdk/tests/vectors/`**: MultiMail v2 `X-MM-Proof` v4 / `mm-body-v1` and `layr0-delegation-v1` / `layr0-approval-v1` golden vectors shared byte-for-byte with [`ghstparticle/multimail`](https://github.com/ghstparticle/multimail).
- **`docs/specs/domain-labels.md`**: Frozen v1 `proofnet-*` labels must never be renamed or reused in v2 protocols.

Do not modify golden vectors to make a failing test pass. Any intentional protocol change requires a spec update under [`docs/specs/`](docs/specs/) and coordinated cross-repo vector updates.

## Code Hygiene

- Keep `layr0-core`, `layr0-sdk`, and `layr0-relay` free of `unsafe` code.
- Keep `layr0` free of SQLite and `layr0-relay` runtime dependencies (`layr0-relay` belongs in `[dev-dependencies]` only).
- Do not add `#[ignore]` to normative MCP tests in `mcp/src` or `mcp/tests` (enforced by CI).

## Security Disclosures

Do not open public issues or pull requests for security vulnerabilities. Report them privately via GitHub Security Advisories as described in [`SECURITY.md`](SECURITY.md).

## License

All contributions are dual-licensed under `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)).
