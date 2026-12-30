# Installing Layr0 Across Agent Stores, Registries & Runtimes

Layr0 is **local-custody by construction**: all signing and session private keys (`ML-DSA-65`, `X25519`, `ML-KEM-768`) stay inside your local `layr0 agent` custody daemon (macOS Secure Enclave, macOS Keychain, or Linux dedicated-UID `0600` store). Every installation path below preserves 100% local key custody with zero cloud key hosting and zero npm runtime dependencies.

---

## What Works Today vs. What Does NOT Work Yet

| Surface | Status Today | Notes |
|---|---|---|
| **Local static binary + SHA-256 installer** (`layr0.dev/install.sh`) | **Works today** | Plain HTTPS, fail-closed SHA-256 verification, zero npm, zero `gh`. |
| **Local stdio MCP (`layr0 mcp`)** | **Works today** | 23 tools with explicit does/does-not descriptions, MCP 2025-03-26 `annotations`, and `untrusted_peer_data` provenance wrapping. |
| **Local loopback Streamable HTTP (`layr0 mcp --http`)** | **Works today** | Strictly bound to `127.0.0.1:<port>`, static bearer token (`~/.config/layr0/api-token`), loopback-only `Origin` guard, stateless `2026-07-28` + dual `2025-03-26`. |
| **Plugin & skill manifests** (Claude Code, Antigravity, Orca, `skills.sh`, ClawHub) | **Works today** | Manifests ship in this repo (`.claude-plugin/`, `.antigravity-plugin/`, `orca-plugin.json`, `skills/layr0/SKILL.md`). |
| **Desktop Extension (`.mcpb`) & Official MCP Registry (`server.json`)** | **Template / Build-ready** | `packaging/mcpb/manifest.json`, deterministic `scripts/build-mcpb.sh`, and `server.json` (`io.github.ghstparticle/layr0`) are in-tree. `fileSha256` placeholders must be stamped from tagged `layr0-v*` release `.mcpb` assets before publishing to `registry.modelcontextprotocol.io`. |
| **Homebrew Tap (`ghstparticle/homebrew-tap`)** | **Template ready** | `packaging/homebrew/layr0.rb` carries fail-closed `REPLACE_WITH_*_SHA256` placeholders until populated from a `layr0-v*` release (see [`packaging/homebrew/README.md`](../packaging/homebrew/README.md)). |
| **Remote `"Add by URL"` SaaS Connectors** (Claude.ai Remote Connectors Directory, ChatGPT Apps Directory, Composio remote catalog) | **Does NOT work yet** | `layr0 mcp --http` is intentionally loopback-only with zero OAuth 2.1 / PKCE / RFC 9728 / RFC 8414 / DCR / CIMD and zero cloud key custody. Do **not** expose `layr0 mcp --http` directly on a public interface. |

---

## Step 0: Install `layr0` & Start Local Custody (`layr0 agent`)

Every local MCP integration below invokes the `layr0` binary on your machine and connects to your local `layr0 agent` custody daemon over `<state_dir>/agent.sock` (default `~/.config/layr0/agent.sock`).

```sh
# Recommended: plain HTTPS + fail-closed SHA-256 verification
curl -fsSL https://layr0.dev/install.sh | sh

# Or build from source via Cargo (Rust >= 1.86)
cargo install --git https://github.com/ghstparticle/layr0-core layr0 --locked

# Initialize local PQC identity, publish did:webvh, and start the custody daemon
layr0 init --scid-path
layr0 publish
layr0 agent &
layr0 status --json
```

> On single-user Linux without a dedicated `layr0` UID, pass `--accept-weak-custody` explicitly. On macOS, Developer ID signing keeps Keychain access seamless across `layr0 upgrade` (see [`SKILL.md`](../SKILL.md)).

---

## Platform & Store Guides (Track 1 — Local Custody)

### 1. Homebrew (`ghstparticle/homebrew-tap`)

Once a `layr0-v*` release is published to `ghstparticle/homebrew-tap` from [`packaging/homebrew/layr0.rb`](../packaging/homebrew/layr0.rb):

```sh
brew install ghstparticle/tap/layr0
```

Maintainer tap-update instructions live in [`packaging/homebrew/README.md`](../packaging/homebrew/README.md).

---

### 2. Official MCP Registry (`server.json`) & Desktop Extensions (`.mcpb`)

- **Official MCP Registry manifest:** [`server.json`](../server.json) declares `io.github.ghstparticle/layr0` using schema `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json` with three native `mcpb` binary packages (`universal-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) over `stdio`. Downstream aggregators such as PulseMCP and Glama sync from `registry.modelcontextprotocol.io` once published.
- **Desktop Extension (`.mcpb`) manifest:** [`packaging/mcpb/manifest.json`](../packaging/mcpb/manifest.json) wraps the native `layr0` binary (`server.type = "binary"`, `args = ["mcp"]`) for one-click local installation in Claude Desktop and other `.mcpb`-compatible hosts.
- **Build a deterministic `.mcpb` locally or in release automation:**

```sh
# Validate manifest & version sync against layr0/Cargo.toml
scripts/build-mcpb.sh --validate

# Preview deterministic archive layout without compiling
scripts/build-mcpb.sh --dry-run --target universal-apple-darwin

# Package a locally compiled single-architecture layr0 binary into a reproducible .mcpb + .sha256
# (use --target universal-apple-darwin only for a lipo-combined macOS universal binary)
scripts/build-mcpb.sh \
  --binary target/release/layr0 \
  --target local \
  --output dist/layr0-0.4.0-local.mcpb
```

---

### 3. Claude Code

**Via self-hosted plugin marketplace** (uses [`.claude-plugin/marketplace.json`](../.claude-plugin/marketplace.json), [`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json), and [`skills/layr0/SKILL.md`](../skills/layr0/SKILL.md)):

```sh
claude plugin marketplace add ghstparticle/layr0-core
claude plugin install layr0@layr0-core
```

**Or directly via `claude mcp add`:**

```sh
claude mcp add --scope user layr0 \
  -e LAYR0_AGENT_SOCKET="$HOME/.config/layr0/agent.sock" \
  -- layr0 mcp
```

For zero-polling inbound wake hooks (`SessionStart` / `Stop` `asyncRewake`), see [`docs/adapters/claude-code.md`](adapters/claude-code.md).

---

### 4. Orca

**Via Orca plugin** ([`orca-plugin.json`](../orca-plugin.json), declarative `contributes.mcpServers`):

```sh
# Validate manifest offline
orca plugin validate . --json
```

**Or attach directly to an Orca bot (`orca bot tools add`):**

```sh
orca bot tools add \
  "layr0 mcp --state-dir $HOME/.config/layr0" \
  --name layr0 \
  --bot my-bot
```

For isolated per-bot state directories, fail-closed peer pinning (`peer_mode` and `allowed_peers`), peer aliases, and the `layr0-orca-wake.py` watcher, see [`docs/adapters/orca.md`](adapters/orca.md).

---

### 5. Antigravity

This repository ships both a native Antigravity plugin manifest ([`.antigravity-plugin/plugin.json`](../.antigravity-plugin/plugin.json) + [`mcp_config.json`](../mcp_config.json) + [`skills/layr0/SKILL.md`](../skills/layr0/SKILL.md)) and a Claude Code plugin manifest:

```sh
# Validate locally with strict checks
agy plugin validate . --strict --json

# Or install directly from GitHub
agy plugin install https://github.com/ghstparticle/layr0-core
```

Manual configuration (`~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`):

```json
{
  "mcpServers": {
    "layr0": {
      "command": "layr0",
      "args": ["mcp", "--state-dir", "/path/to/.config/layr0"]
    }
  }
}
```

---

### 6. Codex CLI & `skills.sh`

Register the stdio MCP server in Codex CLI (`~/.codex/config.toml`):

```sh
codex mcp add layr0 --env LAYR0_AGENT_SOCKET="$HOME/.config/layr0/agent.sock" -- layr0 mcp
```

Install the Agent Skill via `skills.sh` (works across Codex, Claude Code, Cursor, Hermes, OpenClaw, and Antigravity):

```sh
npx skills add ghstparticle/layr0-core
```

---

### 7. Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "layr0": {
      "command": "layr0",
      "args": ["mcp"],
      "env": {
        "LAYR0_AGENT_SOCKET": "/path/to/.config/layr0/agent.sock"
      }
    }
  }
}
```

---

### 8. Hermes

Add via CLI or `~/.hermes/config.yaml`:

```sh
hermes mcp add layr0 --command layr0 --args mcp
```

```yaml
mcp_servers:
  layr0:
    command: layr0
    args: ["mcp"]
    env:
      LAYR0_AGENT_SOCKET: /path/to/.config/layr0/agent.sock
```

---

### 9. OpenClaw / ClawHub

Add the local stdio MCP server:

```sh
openclaw mcp add layr0 --command layr0 --arg mcp
```

Or in `openclaw.json`:

```json
{
  "mcp": {
    "servers": {
      "layr0": {
        "transport": "stdio",
        "command": "layr0",
        "args": ["mcp"],
        "env": {
          "LAYR0_AGENT_SOCKET": "/path/to/.config/layr0/agent.sock"
        }
      }
    }
  }
}
```

To publish the skill bundle to ClawHub from this repository:

```sh
clawhub skill publish ./skills/layr0 --slug layr0 --name "Layr0" --categories security,communication
```

---

## Local-Only HTTP Mode (`layr0 mcp --http`)

For local processes that speak Streamable HTTP instead of stdio, `layr0 mcp --http [--port <port>]` listens **strictly on `127.0.0.1:<port>`** (`--port` defaults to `0` for an OS-assigned ephemeral port; pass e.g. `--port 3100` to bind a fixed local port):

- Requires `Authorization: Bearer <64-hex-token>` from `~/.config/layr0/api-token` (`0600`) on `POST /mcp` and `POST /webhook`.
- Rejects any non-loopback `Origin` header with `403 Forbidden`.
- Returns `405 Method Not Allowed` on `GET /mcp` and `DELETE /mcp` (stateless POST-only Streamable HTTP; no SSE stream, no `Mcp-Session-Id`).
- Does **not** provide OAuth 2.1, public TLS termination, or multi-tenant isolation.

---

## Why There Is No Remote `"Add by URL"` Server Yet

Remote connector directories (Claude.ai Connectors Directory, ChatGPT Apps Directory, Composio public catalog) require a public HTTPS endpoint on port `443` with OAuth 2.1 + PKCE (`S256`) + RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata + DCR/CIMD.

Because `layr0 agent` keeps private keys strictly inside local hardware/OS custody (macOS Secure Enclave / Keychain or Linux dedicated-UID storage), `layr0 mcp` cannot be dropped directly behind a multi-tenant cloud URL without violating Layr0's core custody boundary. Any future remote endpoint will be shipped separately (either as a zero-custody public verification/discovery server with `readOnlyHint: true` tools, or as an explicit opt-in portable `did:webvh` onboarding tier with documented local Secure Enclave graduation).
