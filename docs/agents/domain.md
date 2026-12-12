# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **`CONTEXT.md`** at the repo root (if it exists)
- **`docs/adr/`** — read ADRs that touch the area you're about to work in

If any of these files don't exist, **proceed silently**. Don't flag their absence; don't suggest creating them upfront.

## File structure

Single-context repo. Rust crate — canonical crypto engine.

```
/
├── CONTEXT.md
├── docs/adr/
├── src/            ← Core crypto implementation
├── tests/          ← Integration tests
├── sdk/            ← SDK bindings
├── layr0/          ← `layr0` CLI: custody daemon, stdio MCP, RFC 9421 proxy
├── mcp/            ← `layr0-mcp` standalone MCP server
├── relay/          ← `layr0-relay` self-hostable Wire v2 HTTP relay
├── python/         ← Python bindings
├── benches/        ← Benchmarks
└── reference-agent/ ← Reference agent implementation
```

## Related repos

- `layr0-infra` — Cloudflare Workers infrastructure for the managed relay + directory (private)
- `mcp/` (in this repo) — `layr0-mcp` MCP server for agent integration

## Use the glossary's vocabulary

When your output names a domain concept, use the term as defined in `CONTEXT.md`. Don't drift to synonyms.

## Flag ADR conflicts

If your output contradicts an existing ADR, surface it explicitly rather than silently overriding.
