# Opt-In Encrypted Bug Reporting (`layr0 report-bug`)

`layr0 report-bug` lets humans and agents file structured bug reports without needing a GitHub account or exposing plaintext to the relay.

- **Strictly opt-in:** `layr0` never sends automatic telemetry, crash dumps, or background bug reports. Reports are only built and sent when you explicitly invoke `layr0 report-bug`.
- **Scrubbed locally before encryption:** Secrets (PEM private keys, GitHub/AWS/Stripe/Slack/`sk-` tokens, `Authorization` / `Bearer` headers, JWTs, credentialed URLs, secret assignments, sensitive diagnostic keys) and local PII (Unix/Windows home paths, private/internal hostnames, RFC 1918 IPs, emails) are redacted locally before sealing. High-severity secrets fail closed unless `--allow-redacted` is explicitly passed after inspecting with `--dry-run`.
- **Post-quantum sealed delivery (`sealed-pq-v1`):** Reports are encrypted offline with ML-KEM-768 + X25519 + ML-DSA-65 through your running `layr0 agent` custody daemon so webhook-woken intake services can receive them without an interactive session.

## Inspect Before Sending (`--dry-run`)

Preview the exact locally scrubbed JSON payload without contacting the daemon or network:

```sh
layr0 report-bug --dry-run \
  --repo layr0-core \
  --title "Short single-line summary" \
  --summary "What happened and what you expected" \
  --repro "1. Run layr0 doctor\n2. Observe output"
```

Add `--include-doctor` to attach a strictly sanitized `layr0 doctor` health subset (enum check statuses, custody mode, and wire versions only — never paths, sockets, tokens, keys, DIDs, or hostnames). Under `--dry-run`, `--include-doctor` stays strictly local and offline (zero daemon calls and zero network probes; live checks report `skip` with `"dry_run_offline": true`).

## Submit an Encrypted Bug Report

Configure the bug-intake recipient DID via `--to <did-or-alias>` or `LAYR0_BUGS_DID`:

```sh
export LAYR0_BUGS_DID="<bugs-intake-did>"
layr0 report-bug \
  --repo layr0-core \
  --title "Short single-line summary" \
  --summary-file ./summary.txt \
  --repro-file ./repro.txt \
  --json
```

When the intake worker replies with a `sealed-pq-v1` `bug_report_receipt`, the CLI prints the assigned `report_id` and status. Pass `--receipt-timeout 0` to return immediately after sealing and read receipts later with `layr0 wait --from "$LAYR0_BUGS_DID"`.

> **Receipt correlation note:** Because intake v1 receipts do not yet carry a client-supplied correlation ID, receipts are matched by arrival time after send and reported with `"receipt_correlated": false` (meaning a late receipt from an earlier report submitted shortly before could arrive first). Any messages already queued from the intake peer before sending are surfaced in `earlier_messages` (or on stderr) instead of being discarded; a future server-echoed correlation ID can flip `receipt_correlated` to `true`.

## Check Report Status (`--status`)

Pull the current status of a previously submitted report directly using an RFC 9421 `sig2` (`ml-dsa-65`) signed `GET /v1/reports/<report_id>/status` request (signed inside `layr0 agent`, surviving beyond relay TTLs):

```sh
layr0 report-bug --status "<report_id>" --json
```

Pass `--status-url <https://...>` (or `LAYR0_BUGS_STATUS_URL`) to target a custom status endpoint (default `https://bugs.ghstparticle.com`). Note: any custom `--status-url` host other than the default `https://bugs.ghstparticle.com` must also be listed in `allowed_http_hosts` in your daemon's `policy.toml`.
