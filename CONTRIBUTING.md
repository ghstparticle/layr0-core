# Contributing to `layr0-core`

## Requirements

- **Rust MSRV:** `1.86` (workspace floor in [`Cargo.toml`](Cargo.toml); CI checks `1.86.0` and rejects `1.84.0`).
- **Tools:** `rustfmt`, `clippy`, `cargo-deny` (optional locally, enforced in CI), Python 3.11+ (with `PyYAML` for CI/script tests), and `bun` or `npm` for the cross-runtime `workerd` harness.

## Pull Requests

- **PR titles:** Must follow Conventional Commits (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `perf`, `build`, `style`, `revert`; optional scope such as `fix(sdk): ...`), enforced by the `pr-policy` check ([`.github/workflows/pr-policy.yml`](.github/workflows/pr-policy.yml)).
- **PR template:** Community PRs must keep and complete [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) (intent, approach, scope, risk across crypto/wire/DID/custody/release surfaces, verification commands, AI/automation disclosure, and license confirmation). Maintainer-owned PRs (opened by, or explicitly on behalf of, a trusted maintainer with write/admin access) may use a shorter body; repeat external contributors still keep the template unless a maintainer says otherwise.
- **Conversation & review resolution:** All review threads must be resolved and zero active `CHANGES_REQUESTED` reviews may remain before merge, checked by the same `pr-policy` check.

## AI / Automation Disclosure

Every PR must select one disclosure option in the PR template:

- **No AI or automation was used:** the work was authored manually.
- **Human-reviewed:** AI or automation was used, and a human reviewed the work for intent, fit, and obvious issues before submission.
- **AI-reviewed only:** an AI agent reviewed the work, but no human reviewed it before submission.
- **Fully automated:** generated and submitted without human review for this specific change.

## CODEOWNERS & Supply-Chain Boundaries

Security-sensitive paths are protected in [`.github/CODEOWNERS`](.github/CODEOWNERS) and require review from `@ghstparticle/maintainers`:

- `.github/workflows/`, `.github/scripts/`, `.github/actions/`, `.githooks/`, and `scripts/` (anything CI workflows or hooks can execute)
- `.github/CODEOWNERS` itself
- `.cargo/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, and `build.rs` across the workspace
- `layr0/install.sh`, `package.json`, and `pyproject.toml`

In addition, the supply-chain scan in the `gitleaks` job of [`.github/workflows/security.yml`](.github/workflows/security.yml) acts as a **defense-in-depth tripwire** (backed by GitHub branch Rulesets and `CODEOWNERS` review, not a standalone tamper-proof boundary). It runs first in that job, from a checkout of the **base** branch (never the PR head), and scans PR diffs for unpinned third-party GitHub Actions or Docker images, unsafe `pull_request_target` head checkouts, `write-all` / unauthorized `id-token: write` permissions, `curl`/`wget` piped to shell or base64-decoded execution, new git symlinks, `.cargo/**` changes, suspicious Cargo `git`/`path`/`[patch]`/`[replace]`/`registry-index` overrides or new `build.rs`/`proc-macro` introductions, and install-time `preinstall`/`postinstall` hooks, in-tree Python `backend-path`, or unpinned `package.json` dependencies.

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

When touching `.github/workflows/`, `.github/scripts/`, `scripts/`, `Cargo.toml`, or packaging manifests, run the workflow linter and supply-chain scanner locally:

```sh
actionlint
python3 -m unittest discover -s .github/scripts/verify-supply-chain -p '*_test.py'
python3 .github/scripts/verify-supply-chain/scan.py --base-ref origin/main --head-ref HEAD
```

CI runs the tests with [`cargo-nextest`](https://nexte.st), which starts a separate process for each test. A test must not depend on setup done by another test, and a `static` lock does not serialize tests there.

## Wire Compatibility & Protected Vectors

Deployed clients cannot be force-upgraded, so wire formats and cross-language encodings are frozen contracts:

- **`tests/golden/`**: Wire v1/v2 packets, UCAN/envelope CBOR, ML-KEM-768 KATs, and C2SP `httpsig-pq` conformance vectors.
- **`sdk/tests/vectors/`**: MultiMail v2 `X-MM-Proof` v4 / `mm-body-v1` and `layr0-delegation-v1` / `layr0-approval-v1` golden vectors shared byte-for-byte with [`ghstparticle/multimail`](https://github.com/ghstparticle/multimail).
- **`docs/specs/domain-labels.md`**: Frozen v1 `proofnet-*` labels must never be renamed or reused in v2 protocols.

Do not modify golden vectors to make a failing test pass. Any intentional protocol change requires a spec update under [`docs/specs/`](docs/specs/) and coordinated cross-repo vector updates.

## Cryptography

Never hand-roll cryptographic primitives or custom protocols. Use the reviewed crates that the workspace already depends on, and the formats it already defines: Wire v2, `sealed-pq-v1`, COSE, and RFC 9421. A feature that seems to need a new handshake, key exchange, or cipher needs a design discussion and a spec under [`docs/specs/`](docs/specs/) before any code.

## Code Hygiene

- Keep `layr0-core`, `layr0-sdk`, and `layr0-relay` free of `unsafe` code.
- Keep `layr0` free of SQLite and `layr0-relay` runtime dependencies (`layr0-relay` belongs in `[dev-dependencies]` only).
- Do not add `#[ignore]` to normative MCP tests in `mcp/src` or `mcp/tests` (enforced by CI).

## Security Disclosures

Do not open public issues or pull requests for security vulnerabilities. Report them privately via GitHub Security Advisories as described in [`SECURITY.md`](SECURITY.md).

## License

All contributions are dual-licensed under `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)).
