# Release Guide

This document describes the ordered release procedure for `layr0` binary
releases, deterministic Desktop Extension (`.mcpb`) bundles, `crates.io`
packages, the Official MCP Registry (`server.json`), and PyPI (`layr0`).

## 1. Pre-Release Checklist

Before bumping versions or tagging:

1. Ensure `main` is green across all CI and security checks (`cargo nextest`,
   `cargo test --workspace --doc`, `cargo clippy`, `cargo fmt`, MSRV `1.86.0`,
   `cargo-deny`, `cargo-audit`, and packaging manifest tests).
2. Cut a dedicated version-bump PR that updates:
   - `Cargo.toml` (`layr0-core`), `sdk/Cargo.toml` (`layr0-sdk`),
     `layr0/Cargo.toml` (`layr0`), `relay/Cargo.toml` (`layr0-relay`), and
     `mcp/Cargo.toml` (`layr0-mcp`, if releasing a new MCP version), plus
     intra-workspace dependency versions and lockfiles (`Cargo.lock`,
     `stress/fuzz/Cargo.lock`).
   - Packaging manifests: `server.json`, `packaging/mcpb/manifest.json`,
     `packaging/homebrew/layr0.rb`, `packaging/homebrew/README.md`,
     `docs/packaging/layr0.rb`, `.claude-plugin/plugin.json`,
     `.claude-plugin/marketplace.json`, `.antigravity-plugin/plugin.json`,
     `orca-plugin.json`, `SKILL.md`, `skills/layr0/SKILL.md`, and
     `docs/INSTALL_STORES.md`.
   - `CHANGELOG.md` (move `## [Unreleased]` items into the dated release heading).
3. Verify packaging manifest sync and `.mcpb` validation locally:

```sh
bash scripts/build-mcpb.sh --validate
bash scripts/build-mcpb.sh --dry-run --target universal-apple-darwin
python3 -m unittest scripts/tests/test_packaging_manifests.py
```

## 2. GitHub Binary & `.mcpb` Release (`layr0-v<version>`)

Pushing a `layr0-v<version>` tag to `ghstparticle/layr0-core` runs
[`.github/workflows/release-layr0.yml`](../.github/workflows/release-layr0.yml)
strictly on GitHub-hosted runners (`ubuntu-latest`, `ubuntu-24.04-arm`, and
`macos-15`):

1. **`validate-release`** asserts that the tag suffix matches `layr0/Cargo.toml`.
2. **`verify-gates`** runs `cargo test -p layr0 --locked`,
   `scripts/tests/install_smoke.sh`, `scripts/build-mcpb.sh --validate`, and
   `scripts/tests/test_packaging_manifests.py`.
3. **`build-linux`** builds static musl binaries for
   `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, archives each
   `.tar.gz` + `.tar.gz.sha256`, and invokes `scripts/build-mcpb.sh` to build
   each deterministic `.mcpb` + `.mcpb.sha256`.
4. **`build-macos-universal`** builds `aarch64-apple-darwin` and
   `x86_64-apple-darwin` with the Secure Enclave Swift shim (Xcode 26+ / Swift
   >= 6.2), combines them with `lipo`, Developer-ID signs and notarizes
   `dist/universal/layr0` (when the five Apple signing secrets are configured),
   destroys the temporary signing keychain, archives `.tar.gz` + `.tar.gz.sha256`,
   and invokes `scripts/build-mcpb.sh` on the signed universal binary to build
   `layr0-<version>-universal-apple-darwin.mcpb` + `.mcpb.sha256`.
5. **`release`** (tag push on `ghstparticle/layr0-core` only) verifies all 12
   release assets and all 6 SHA-256 files before creating the GitHub Release:
   - `layr0-<version>-universal-apple-darwin.tar.gz` (+ `.sha256`)
   - `layr0-<version>-x86_64-unknown-linux-musl.tar.gz` (+ `.sha256`)
   - `layr0-<version>-aarch64-unknown-linux-musl.tar.gz` (+ `.sha256`)
   - `layr0-<version>-universal-apple-darwin.mcpb` (+ `.sha256`)
   - `layr0-<version>-x86_64-unknown-linux-musl.mcpb` (+ `.sha256`)
   - `layr0-<version>-aarch64-unknown-linux-musl.mcpb` (+ `.sha256`)

To dry-run the release build without publishing a GitHub Release:

```sh
gh workflow run release-layr0.yml --ref main -f version=<version>
```

## 3. `crates.io` Ordered Publish Sequence

Workspace crates have strict internal dependencies and **must** be published in
topological order. Wait for crates.io index propagation (typically 15–30 seconds)
between tiers before publishing downstream crates.

| Order | Crate | Path | Internal Dependencies | Status |
|---|---|---|---|---|
| 1 | `layr0-core` | `.` | *(none)* | Publishable |
| 2 | `layr0-sdk` | `sdk/` | `layr0-core` | Publishable |
| 3 | `layr0-mcp` | `mcp/` | `layr0-core`, `layr0-sdk` | Publishable |
| 3 (optional) | `layr0-relay` | `relay/` | `layr0-core`, `layr0-sdk` | Publishable |
| 4 | `layr0` | `layr0/` | `layr0-core`, `layr0-sdk`, `layr0-mcp` (`layr0-relay` is path-only dev-dep) | Publishable |
| — | `layr0-py` | `python/` | `layr0-core` | `publish = false` (ships on PyPI as `layr0`) |
| — | `reference-agent` | `reference-agent/` | `layr0-core`, `layr0-sdk` | `publish = false` |

### Local Pre-Publish Verification (Before Upstream Crates Are on `crates.io`)

The repository `.cargo/config.toml` patches `layr0-core` and `layr0-sdk` to the
local workspace so pre-publish packaging can be verified before those versions
exist on `crates.io`. Pass a temporary CLI `--config` override for `layr0-mcp`
when dry-running `layr0`:

```sh
# Inspect exact tarball contents (must include LICENSE-MIT, LICENSE-APACHE, NOTICE, README.md)
for crate in layr0-core layr0-sdk layr0-mcp layr0 layr0-relay; do
  cargo package -p "$crate" --list
done

# Dry-run packaging and build verification across all publishable crates
cargo publish -p layr0-core --dry-run --locked
cargo publish -p layr0-sdk --dry-run --locked
cargo publish -p layr0-mcp --dry-run --locked
cargo publish -p layr0-relay --dry-run --locked
cargo publish -p layr0 --dry-run --locked \
  --config 'patch.crates-io.layr0-mcp.path="mcp"'
```

### Live `crates.io` Publish Commands

Run each tier in order from a clean checkout of the tagged commit on
`ghstparticle/layr0-core`.

1. **Tier 1 (`layr0-core`):** Publish `layr0-core` first (it has no internal
   workspace dependencies) and wait for it to appear in the `crates.io` sparse
   index (typically 15–30 seconds):

```sh
cargo publish -p layr0-core --locked
```

2. **Remove `.cargo/config.toml` `[patch.crates-io]` before Tier 2+:**
   Before publishing `layr0-sdk`, `layr0-mcp`, `layr0-relay`, or `layr0`,
   remove the local `[patch.crates-io]` entries from `.cargo/config.toml` (and
   do **not** pass `--config patch.crates-io.*` overrides). This forces Cargo
   to resolve and verify every downstream crate against the live published
   `crates.io` upstream crates and record full registry integrity checksums in
   the packaged `Cargo.lock`.

3. **Tier 2 (`layr0-sdk`):** After `layr0-core` is live on `crates.io`, publish
   `layr0-sdk` and wait for index propagation:

```sh
cargo publish -p layr0-sdk --locked
```

4. **Tier 3 (`layr0-mcp`, plus optional `layr0-relay`):** After `layr0-sdk` is
   live on `crates.io`, publish `layr0-mcp` (and optionally `layr0-relay`) and
   wait for index propagation:

```sh
cargo publish -p layr0-mcp --locked
# Optional: self-hostable reference relay
cargo publish -p layr0-relay --locked
```

5. **Tier 4 (`layr0`):** After `layr0-mcp` is live on `crates.io`, publish
   `layr0`:

```sh
cargo publish -p layr0 --locked
```

## 4. Official MCP Registry & Other Distribution Channels

- **Official MCP Registry (`server.json`):** After `layr0-v<version>` publishes
  the three `.mcpb.sha256` assets, replace the `REPLACE_WITH_*_SHA256`
  placeholders in `server.json` with the verified lowercase 64-hex SHA-256
  digests from the GitHub Release and submit `server.json` via the MCP Registry
  publisher.
- **Homebrew:** Update the SHA-256 checksums in `packaging/homebrew/layr0.rb`
  and `docs/packaging/layr0.rb` from the three `.tar.gz.sha256` release assets.
- **PyPI (`layr0` Python bindings):** Tag `py-v<version>` on
  `ghstparticle/layr0-core` to trigger `.github/workflows/release-pypi.yml`
  (OIDC Trusted Publishing; see [`docs/PYPI_TRUSTED_PUBLISHER.md`](PYPI_TRUSTED_PUBLISHER.md)).

## 5. Post-Release GitHub & Website Sync (Tier A / Tier B)

After a release ships, keep public GitHub surfaces and `ghstparticle.com` in
sync using a two-tier cadence so routine releases never stall on copy edits
while material site prose stays calm and proof-first.

### Tier A — Engineering Auto-Maintains (Every Release, No Editorial Pass)

Update these surfaces directly as part of every release:

- **GitHub Release & packaging artifacts:** Verify all release assets and
  `.sha256` digests, update `ghstparticle/homebrew-tap`, and stamp verified
  checksums into `server.json` and `packaging/*`.
- **GitHub org profile:** Update `ghstparticle/.github/profile/README.md` with
  current release version pins and public repository links.
- **Machine-readable website metadata:** Sync version pins across
  `ghstparticle.com` JSON-LD, `llms.txt`, and `.well-known/agent-skills/`.
- **CLI reference docs:** Sync `/layr0/docs` CLI and flag reference pages with
  shipped command output.
- **Version-pin discipline:** Keep minor version numbers out of body paragraphs
  on `/`, `/layr0`, and `/layr0/higgs` (at most a single metadata line per page)
  so routine releases require zero prose rewrites.

### Tier B — Editorial Review (`ghstparticle.com` Prose)

Trigger a Tier B handoff whenever a release introduces any of the following:

- a newly live install channel,
- a major user-facing capability,
- a new live demo, or
- a changed security or positioning claim.

Prepare a crisp 5-line editorial brief covering:

1. **Newly live verified URLs and channels** (confirmed reachable after publish).
2. **User-facing change** in 1–2 sentences.
3. **What is explicitly NOT live yet** (pending registries, staged channels, or
   unreleased surfaces).
4. **Affected pages** on `ghstparticle.com` (for example `/`, `/layr0`, or
   `/layr0/higgs`).
5. **Release tag / reference link** for verification.

Wait for minimal editorial copy edits before modifying `/` or `/layr0` prose so
the site remains calm, accurate, and proof-first.
