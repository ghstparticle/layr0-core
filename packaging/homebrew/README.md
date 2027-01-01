# Homebrew Tap Packaging (`ghstparticle/homebrew-tap`)

`packaging/homebrew/layr0.rb` is the canonical Homebrew formula template for:

```sh
brew install ghstparticle/tap/layr0
```

## Release Automation Hook (`layr0-v*` tags)

`.github/workflows/release-layr0.yml` intentionally keeps its release publish gates minimal and self-contained. When publishing a tagged `layr0-v<version>` release to the separate `ghstparticle/homebrew-tap` repository:

1. Download the three `.sha256` checksum files from the `layr0-v<version>` GitHub Release:
   - `layr0-<version>-universal-apple-darwin.tar.gz.sha256`
   - `layr0-<version>-aarch64-unknown-linux-musl.tar.gz.sha256`
   - `layr0-<version>-x86_64-unknown-linux-musl.tar.gz.sha256`
2. Render `Formula/layr0.rb` from `packaging/homebrew/layr0.rb` by replacing:
   - `version "<version>"`
   - `REPLACE_WITH_MACOS_UNIVERSAL_SHA256`
   - `REPLACE_WITH_LINUX_ARM64_SHA256`
   - `REPLACE_WITH_LINUX_X86_64_SHA256`
3. Verify no `REPLACE_WITH_` placeholder remains and every SHA-256 matches `^[0-9a-f]{64}$` before committing to `ghstparticle/homebrew-tap`.

### Example Tap Update Snippet (Post-Release Workflow or Operator Script)

```sh
set -euo pipefail
VERSION="0.6.2"
TAG="layr0-v${VERSION}"
BASE="https://github.com/ghstparticle/layr0-core/releases/download/${TAG}"

MACOS_SHA="$(curl -fsSL "${BASE}/layr0-${VERSION}-universal-apple-darwin.tar.gz.sha256" | awk '{print $1}')"
LINUX_ARM64_SHA="$(curl -fsSL "${BASE}/layr0-${VERSION}-aarch64-unknown-linux-musl.tar.gz.sha256" | awk '{print $1}')"
LINUX_X64_SHA="$(curl -fsSL "${BASE}/layr0-${VERSION}-x86_64-unknown-linux-musl.tar.gz.sha256" | awk '{print $1}')"

for sha in "$MACOS_SHA" "$LINUX_ARM64_SHA" "$LINUX_X64_SHA"; do
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid sha256: $sha" >&2; exit 1; }
done

sed -E \
  -e "s/^  version \"[^\"]+\"/  version \"${VERSION}\"/" \
  -e "s/REPLACE_WITH_MACOS_UNIVERSAL_SHA256/${MACOS_SHA}/" \
  -e "s/REPLACE_WITH_LINUX_ARM64_SHA256/${LINUX_ARM64_SHA}/" \
  -e "s/REPLACE_WITH_LINUX_X86_64_SHA256/${LINUX_X64_SHA}/" \
  packaging/homebrew/layr0.rb > Formula/layr0.rb

if grep -q 'REPLACE_WITH_' Formula/layr0.rb; then
  echo "error: unreplaced SHA-256 placeholder remains in Formula/layr0.rb" >&2
  exit 1
fi
```

To automate this on every `layr0-v*` release without modifying `release-layr0.yml` publish gates, trigger a dedicated `repository_dispatch` or `release: published` workflow inside `ghstparticle/homebrew-tap` that runs the fail-closed rendering snippet above and opens a PR against `ghstparticle/homebrew-tap`.
