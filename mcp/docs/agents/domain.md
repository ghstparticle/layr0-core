# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **`CONTEXT.md`** at the repo root (if it exists)
- **`docs/adr/`** — read ADRs that touch the area you're about to work in

If any of these files don't exist, **proceed silently**. Don't flag their absence; don't suggest creating them upfront.

## File structure

Single-context repo. Rust binary — MCP server for agent integration.

```
/
├── CONTEXT.md
├── docs/adr/
├── src/            ← MCP server implementation
└── tests/          ← Integration tests
```

## Related repos

- `layr0-infra` — Cloudflare Workers infrastructure (relay + directory)
- `layr0-core` — Crypto engine (canonical crate)
- `layr0` — Workspace root / research

## Use the glossary's vocabulary

When your output names a domain concept, use the term as defined in `CONTEXT.md`. Don't drift to synonyms.

## Flag ADR conflicts

If your output contradicts an existing ADR, surface it explicitly rather than silently overriding.
