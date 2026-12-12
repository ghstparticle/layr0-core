# Sensitive-Scan Gate (local, fail-closed)

This repo ships with a **local** pseudonymity/sensitive-content gate. There is
deliberately **no CI variant**: scanning in CI would expose the private pattern
list to public run logs, so enforcement lives on org machines, before anything
leaves them.

## Design in one paragraph

The repo tree carries only **public data**: allowlists under
`.github/actions/sensitive-scan/references/` (known-public claims and
endpoints) and tracked hooks under `.githooks/`. The scan **engine** and the
**private pattern list** never enter this tree. The engine lives in a
machine-local checkout of the (private) `ghst-infra` repo; the patterns are
delivered from Proton Pass to an out-of-repo path at bootstrap. The engine's
path seams (`--patterns` / `--claims` / `--endpoints`) connect the three parts
at scan time.

## Layers

| Layer | Where | Trigger | Coverage |
|-------|-------|---------|----------|
| L0 | agent-harness guard (org machines, machine-wide) | every agent-driven `git commit` / `git push` toward an org repo | catches never-bootstrapped clones and disarmed hooks; fail-closed |
| L1 | `.githooks/pre-commit` | commit (scans **staged** content) | armed clones |
| L2 | `.githooks/pre-push` | push to an org remote (outgoing range) | armed clones |
| L3 | merge tooling | PR merge | externally-homed scan of the merge target |

L2 scans changed blobs in every unpublished commit, including merge ancestry
and content later deleted or reverted. For a new ref it excludes only commits
advertised by the actual destination, rather than trusting local tracking
refs. If that query fails, it scans all ancestry. Blobs are read directly so
`export-ignore` attributes cannot hide outgoing content. A blocked historical
blob must be removed from unpublished history before retrying the push.

Residual (named, accepted): a human-typed commit in a raw terminal on a
never-provisioned machine bypasses L0–L2; L3 and the pre-publish external scan
backstop it.

## Provisioning (org machines)

One command, re-runnable:

```sh
bash scripts/sensitive-gate-bootstrap.sh
```

It resolves the engine checkout, fetches the private pattern list from Proton
Pass (`pass-cli`, Layr0 vault), materializes it to
`~/.config/layr0-sensitive/patterns.txt` (file `0600`, dir `0700`), records the
engine path, and points `core.hooksPath` at the tracked `.githooks/` (relative,
so linked worktrees resolve it). Re-running refreshes the patterns and
re-asserts the hook wiring.

Environment seams (a value already exported in your shell is respected, never
overridden):

| Variable | Default | Meaning |
|----------|---------|---------|
| `LAYR0_SENSITIVE_DIR` | `~/.config/layr0-sensitive` | config/marker dir |
| `LAYR0_GHST_INFRA_ROOT` | `~/Documents/GitHub/ghst-infra` | engine checkout |

**Fail-closed semantics:** missing `pass-cli`, missing vault item, or an empty
pattern payload exits non-zero and materializes nothing — there is no
half-provisioned state. A failed *refresh* on an already-provisioned machine
keeps the existing (possibly stale) patterns and still exits non-zero. At scan
time, an unresolvable or empty pattern source makes the engine exit `2`
(blocking), never silently pass.

## External contributors

If you are not an org member: **none of this applies to you, by design.** The
hooks detect an unprovisioned machine / non-org remote and no-op with a notice;
commits and pushes to your fork work normally. You cannot provision the gate
(the pattern list is org-private) and you do not need to — the org runs the
gate on its side of the boundary before anything is published.

## Troubleshooting

- `engine not found` — clone `ghst-infra` or export `LAYR0_GHST_INFRA_ROOT`.
- `pass-cli not found` — org machines: install Proton Pass CLI and sign in.
- Hooks stopped firing — some tools rewrite `core.hooksPath`; re-run the
  bootstrap (it re-asserts `.githooks`). The harness-level guard (L0) blocks
  agent-driven commits in that state, so drift is caught, not silent.
