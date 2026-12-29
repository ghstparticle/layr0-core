<!--
Maintainer-owned PRs may use a shorter body. Community PRs must keep and complete these sections.
Write for reviewers: explain why this change is right, not every line that changed.
-->

## Intent

<!-- What problem does this solve? Link the issue if one exists. -->

Issue:

<!-- Use Closes/Fixes only when this PR fully resolves the issue. Use Refs or N/A otherwise. -->

## Approach

<!-- Explain the fix shape or design choice. Avoid a file-by-file change list. -->

## Scope

Primary area:

<!-- e.g., layr0-core, layr0-sdk, layr0, layr0-mcp, layr0-relay, layr0-py, ci/docs -->

Why this belongs in `layr0-core`:

## Risk

<!--
What could this break? Call out impact across any of the following (or write "N/A"):
- Cryptography (ML-DSA-65, ML-KEM-768, X25519, AEAD, KDF, zeroize, constant-time checks)
- Wire protocol & frozen golden vectors (tests/golden/, sdk/tests/vectors/, docs/specs/domain-labels.md)
- DID / did:webvh resolution, Agent Cards, or delegation/approval verification
- Custody daemon (layr0 agent), key storage, or layr0-mcp tool surface
- Release, packaging, workflows, or supply-chain boundaries
-->

N/A

## Verification

<!-- List exact commands actually run. Say "Not run" with a reason if skipped. -->

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace -- -D warnings`
- [ ] `cargo nextest run --workspace` (or `cargo test --workspace --locked`) and `cargo test --workspace --doc`
- [ ] `cargo deny check` (if dependencies or `Cargo.toml`/`Cargo.lock` changed)
- [ ] `bash tests/xruntime/run.sh` (if ML-DSA-65, COSE, RFC 9421, or MultiMail v2 verification changed)
- [ ] `python3 scripts/tests/test_skill_md_sync.py` (if CLI subcommands, MCP tools, installer, or `SKILL.md` changed)
- [ ] Frozen golden vectors (`tests/golden/`, `sdk/tests/vectors/`) were not modified without a matching spec update

## AI / Automation Disclosure

<!-- Select one option that best describes how this PR was authored and reviewed. -->

- [ ] No AI or automation was used
- [ ] Human-reviewed: AI or automation was used, and a human reviewed the work for intent, fit, and obvious issues before submission
- [ ] AI-reviewed only: an AI agent reviewed the work, but no human reviewed it before submission
- [ ] Fully automated: generated and submitted without human review for this specific change

## License

- [ ] By submitting this pull request, I confirm my contribution is dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`).
