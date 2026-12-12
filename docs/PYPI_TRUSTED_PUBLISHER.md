# PyPI Trusted Publisher setup (human-required)

The release workflow (`.github/workflows/release-pypi.yml`) publishes the `layr0`
package to PyPI using **OIDC Trusted Publishing** — there is **no API token**
stored as a repo or org secret. For the publish step to succeed, a human with
owner rights on the PyPI `layr0` project must register this repository as a
trusted publisher **once**, before the first release.

## One-time PyPI configuration

1. Sign in to <https://pypi.org> as an owner of the `layr0` project.
   - If the project does not exist yet, use **PyPI → Your projects → Publishing**
     to add a *pending* trusted publisher so the very first upload creates it.
2. Go to **Manage project → Settings → Publishing** (or *Publishing* for a
   pending publisher) and add a **GitHub Actions** trusted publisher with
   **exactly** these values:

   | Field | Value |
   |-------|-------|
   | Owner | `ghstparticle` |
   | Repository | `layr0-core` |
   | Workflow filename | `release-pypi.yml` |
   | Environment | `pypi` |

   The workflow filename and environment name **must match** the workflow:
   the publish job sets `environment: { name: pypi }` and the file is
   `release-pypi.yml`. A mismatch causes the OIDC token exchange to be rejected.

   The canonical public home is `ghstparticle/layr0-core`. The OIDC claim
   carries the repository's *current* owner, so if a publish ever runs while
   the repo still lives at `multimail-dev/layr0-core` (pre-transfer), the
   trusted publisher must name Owner `multimail-dev` for that run. After the
   transfer, update (or re-add) the publisher with Owner `ghstparticle`.

3. (Recommended) In the GitHub repo, create a **`pypi`** environment
   (Settings → Environments) and optionally add a required reviewer or a tag
   deployment-branch rule. The workflow already gates the publish job on a
   version-tag push to the canonical repo (`ghstparticle/layr0-core`, or its
   pre-transfer name `multimail-dev/layr0-core`); the environment adds a second,
   GitHub-side approval surface.

## How a release happens (after the one-time setup)

```bash
# Maintainer, on the canonical repo, after the version is bumped and merged:
git tag py-v0.1.0
git push origin py-v0.1.0
```

The tag push triggers `release-pypi.yml`:

- The `build` matrix produces abi3 wheels (Linux x86_64/aarch64, macOS
  x86_64/arm64, Windows x64) and the `sdist` job produces the source tarball.
- The `publish` job runs **only** for a `py-v*` tag push on
  the canonical repo (`ghstparticle/layr0-core` or its pre-transfer name
  `multimail-dev/layr0-core`; never on a fork, never on `workflow_dispatch`),
  after asserting that the tag suffix exactly matches the version in
  `python/pyproject.toml`, then
  requests an OIDC token (`id-token: write`, scoped to that job alone), and
  uploads every artifact to PyPI.

## Dry run (no publish)

To validate the build matrix without releasing, trigger the workflow manually:

```bash
gh workflow run release-pypi.yml --ref <branch> -f version=0.1.0 -f dry_run=true
```

`workflow_dispatch` validates the supplied version and builds the same wheels +
sdist, but the `publish` job is skipped because its `if:` also requires a tag
push. A mismatched `version` fails in the non-publishing validation job before
any artifact build, and nothing from a dispatch reaches PyPI.

## Security invariants (do not regress)

- **No PyPI token** as a repo/org secret. Publishing is OIDC-only.
- **Every third-party action is SHA-pinned** in `release-pypi.yml`.
- `id-token: write` appears on the **publish job only**; the workflow default is
  `contents: read`.
- The publish job's `if:` pins `github.repository` to `ghstparticle/layr0-core`
  or its pre-transfer name `multimail-dev/layr0-core`, so a fork that runs this
  workflow cannot publish. Drop the `multimail-dev` alternative once the
  transfer has landed.
