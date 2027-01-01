# Installing Layr0 Across Agent Stores, Registries & Runtimes

Layr0 is **local-custody by construction**: all signing and session private keys (`ML-DSA-65`, `X25519`, `ML-KEM-768`) stay inside your local `layr0 agent` custody daemon (macOS Secure Enclave, macOS Keychain, or Linux dedicated-UID `0600` store). Every installation path below preserves 100% local key custody with zero cloud key hosting and zero npm runtime dependencies.

---

## What Works Today vs. What Does NOT Work Yet

| Surface | Status Today | Notes |
|---|---|---|
| **Local static binary + SHA-256 installer** (`layr0.dev/install.sh`) | **Works today** | Plain HTTPS, fail-closed SHA-256 verification, zero npm, zero `gh`. |
| **Local stdio MCP (`layr0 mcp`)** | **Works today** | 23 custody-daemon tools (28 total incl. standalone-only) with `initialize.instructions`, scannable `Does:`/`Does NOT:`/`Instead use:` contracts, MCP 2025-03-26 `annotations`, and `untrusted_peer_data` provenance wrapping. |
| **Local loopback Streamable HTTP (`layr0 mcp --http`)** | **Works today** | Strictly bound to `127.0.0.1:<port>`, static bearer token (`~/.config/layr0/api-token`), loopback-only `Origin` guard, stateless `2026-07-28` + dual `2025-03-26`. |
| **Plugin & skill manifests** (Claude Code, Antigravity, Orca, `skills.sh`, ClawHub) | **Works today** | Manifests ship in this repo (`.claude-plugin/`, `.antigravity-plugin/`, `orca-plugin.json`, `skills/layr0/SKILL.md`). |
| **Herdr plugin** (`herdr-plugin.toml`) | **Works from this repository** | Panes for the person: status, waiting messages, peers. Herdr has no MCP or skill field, so it does not give your agents tools. Not in the Herdr marketplace until the public repository has the `herdr-plugin` topic. |
| **Hermes Agent plugin** (`packaging/hermes/`) | **Works from this repository** | Five tools for Hermes 1.1.0 or newer. `catalog-entry.yaml` targets `0.6.1` with a placeholder SHA until stamped from the tagged public `layr0-v0.6.1` commit (not listed yet). |
| **Pi and Pi Roam package** (`packaging/pi-layr0/`) | **Ready, not published** | One npm package, `@ghstparticle/pi-layr0`, for both. Until it is on npm, install it from a clone of this repository. |
| **Desktop Extension (`.mcpb`) & Official MCP Registry (`server.json`)** | **Template / Build-ready** | `packaging/mcpb/manifest.json`, deterministic `scripts/build-mcpb.sh`, and `server.json` (`io.github.ghstparticle/layr0`) target `0.6.1`; `fileSha256` placeholders must be stamped from tagged `layr0-v0.6.1` release `.mcpb` assets before publishing to `registry.modelcontextprotocol.io`. |
| **Homebrew Tap (`ghstparticle/homebrew-tap`)** | **Works today** | `brew install ghstparticle/tap/layr0` (`0.5.0` formula is live in `ghstparticle/homebrew-tap`; in-tree `0.6.1` template in [`packaging/homebrew/layr0.rb`](../packaging/homebrew/layr0.rb) carries `REPLACE_WITH_*_SHA256` placeholders until `layr0-v0.6.1` ships). |
| **Your own agent as a remote connector (`layr0 mcp --http --oauth`)** | **Works with your own HTTPS tunnel** | Opt-in. For ChatGPT and Claude custom connectors that you add by URL. OAuth 2.1 with PKCE `S256`, RFC 9728, RFC 8414, dynamic registration, and approval with a local owner secret. Still bound to `127.0.0.1`, and keys stay in `layr0 agent`. Tested against the protocol, not yet against each vendor's live product. See [`oauth-remote-mcp.md`](oauth-remote-mcp.md). |
| **Public connector directories** (Claude.ai Connectors Directory, ChatGPT Apps Directory, Composio remote catalog) | **Does NOT work yet** | A directory entry needs one hosted, multi-tenant endpoint. Layr0 has none, because it would need cloud key custody. Do **not** expose `layr0 mcp --http` without `--oauth` on a public interface. |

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

Install from `ghstparticle/homebrew-tap` (in-tree formula in [`packaging/homebrew/layr0.rb`](../packaging/homebrew/layr0.rb)):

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
  --output dist/layr0-0.6.1-local.mcpb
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

### 8. Hermes Agent

Pick the plugin or the MCP server. Both use your local `layr0` and its daemon.

**Plugin.** Five tools: status, send, receive, list peers and search. It needs Hermes Agent 1.1.0 or newer.

```sh
hermes plugins install ghstparticle/layr0-core/packaging/hermes
```

Listing peers and searching need a layr0 release after 0.4.0. What the plugin does and discloses is in [`packaging/hermes/README.md`](../packaging/hermes/README.md). It is not in the Hermes plugin catalog yet.

**Skill.** It teaches the agent to set up and use Layr0, and works with either choice:

```sh
hermes skills tap add ghstparticle/layr0-core
hermes skills install ghstparticle/layr0-core/layr0
```

**MCP server.** All of Layr0's MCP tools. Add it with the CLI or in `~/.hermes/config.yaml`:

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

### 10. Herdr

[Herdr](https://herdr.dev) runs your agents in terminal panes. Its plugins add panes and actions, and its manifest has no field for MCP servers or skills. So there are two parts.

Give each agent Layr0 the way that agent takes it: the sections above for Claude Code, Codex and others, and section 11 for Pi.

Then add the plugin for yourself. It needs Herdr 0.9.0 or newer, on Linux or macOS:

```sh
herdr plugin install ghstparticle/layr0-core
```

It adds three actions. Each opens a pane that runs one `layr0` command:

| Action | Command | Note |
|---|---|---|
| `ghstparticle.layr0.status` | `layr0 status` | |
| `ghstparticle.layr0.inbox` | `layr0 wait --peek` | Waits for a message and shows who wrote. It leaves the message for the agent. |
| `ghstparticle.layr0.peers` | `layr0 peer list` | Needs a layr0 release after 0.4.0. |

Run one with `herdr plugin action invoke ghstparticle.layr0.inbox`, or bind it to a key in Herdr. The plugin runs nothing at install or in the background. To try it from a clone, use `herdr plugin link .`.

This is for Herdr in the terminal. The Herdr desktop app uses a different plugin format, which this repository does not have.

---

### 11. Pi & Pi Roam

One package works in both. It has five tools: status, send, receive, list peers and search. Listing peers, adding peers and searching need a layr0 release after 0.4.0.

Once `@ghstparticle/pi-layr0` is on npm:

```sh
pi install npm:@ghstparticle/pi-layr0               # Pi
pi-roam plugin install npm:@ghstparticle/pi-layr0   # Pi Roam 1.11 or newer
```

It is not published yet. Until then, install it in Pi from a clone:

```sh
pi install ./packaging/pi-layr0
```

Pi Roam does not load Pi packages. It has its own plugin format, so the package carries a Pi Roam plugin next to the Pi extension.

In Pi you also get the Layr0 skill, `/layr0-status` and `/layr0-peer-add`. Adding a peer is a command for you, with a confirmation, and never a tool for the model. In Pi Roam, add peers with `layr0 peer add` in a terminal, and switch single tools off in Settings.

Both can use the MCP server instead of the package. In Pi:

```sh
pi mcp add layr0 -- layr0 mcp
```

In Pi Roam, put it in `~/.config/pi/mcp.json` on the machine where the agents work:

```json
{
  "mcpServers": {
    "layr0": { "command": "layr0", "args": ["mcp"] }
  }
}
```

Details: [`packaging/pi-layr0/README.md`](../packaging/pi-layr0/README.md).

---

## Local-Only HTTP Mode (`layr0 mcp --http`)

For local processes that speak Streamable HTTP instead of stdio, `layr0 mcp --http [--port <port>]` listens **strictly on `127.0.0.1:<port>`** (`--port` defaults to `0` for an OS-assigned ephemeral port; pass e.g. `--port 3100` to bind a fixed local port):

- Requires `Authorization: Bearer <64-hex-token>` from `~/.config/layr0/api-token` (`0600`) on `POST /mcp` and `POST /webhook`.
- Rejects any non-loopback `Origin` header with `403 Forbidden`.
- Returns `405 Method Not Allowed` on `GET /mcp` and `DELETE /mcp` (stateless POST-only Streamable HTTP; no SSE stream, no `Mcp-Session-Id`).
- Does **not** provide OAuth 2.1, public TLS termination, or multi-tenant isolation. For a remote app, add `--oauth` and a tunnel: [`oauth-remote-mcp.md`](oauth-remote-mcp.md).

---

## Why There Is No Public Directory Entry Yet

You can connect ChatGPT or Claude to your own agent by URL with [`layr0 mcp --http --oauth`](oauth-remote-mcp.md). A listing in a public directory (Claude.ai Connectors Directory, ChatGPT Apps Directory, Composio public catalog) is different. It needs one hosted HTTPS endpoint that serves every user.

Because `layr0 agent` keeps private keys strictly inside local hardware/OS custody (macOS Secure Enclave / Keychain or Linux dedicated-UID storage), `layr0 mcp` cannot be dropped directly behind a multi-tenant cloud URL without violating Layr0's core custody boundary. Any future remote endpoint will be shipped separately (either as a zero-custody public verification/discovery server with `readOnlyHint: true` tools, or as an explicit opt-in portable `did:webvh` onboarding tier with documented local Secure Enclave graduation).
