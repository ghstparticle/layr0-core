# org-remote.sh — D3a org-remote matching matrix (sourced helper).
# Used by .githooks/pre-push and the machine-wide harness guard, so the
# classification logic exists exactly once. Public-safe: the org owner list
# below is the org's PUBLIC GitHub namespace.
#
# org_remote_class URL  -> echoes one of: org | external | ambiguous
#   org       definitely an org-owned github.com remote
#   external  definitely github.com but a different owner
#   ambiguous anything we cannot positively classify (non-github hosts,
#             local paths, exotic schemes). Callers decide per signal:
#             ambiguous + org-machine marker => treat as org (fail closed);
#             ambiguous without the marker   => not our enforcement problem.
ORG_OWNERS="multimail-dev ghstparticle"

org_remote_class() {
  local url scheme_ssh=0 rest owner
  url="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
  [ -n "$url" ] || { echo ambiguous; return 0; }
  url="${url#git+}"
  case "$url" in ssh://*) scheme_ssh=1; url="${url#ssh://}";; esac
  url="${url#git@}"
  case "$url" in
    https://*) url="${url#https://}";;
    http://*)  url="${url#http://}";;
  esac
  case "$url" in
    github.com:*) rest="${url#github.com:}";;
    github.com/*) rest="${url#github.com/}";;
    *) echo ambiguous; return 0;;
  esac
  # ssh:// URLs may carry a port after the colon (ssh://git@github.com:22/owner).
  # Only the ssh scheme has ports; scp-like colon syntax does not.
  if [ "$scheme_ssh" -eq 1 ]; then
    case "$rest" in
      [0-9]*/*)
        case "${rest%%/*}" in
          *[!0-9]*) : ;;            # owner merely starts with a digit — keep it
          *) rest="${rest#*/}" ;;   # all-digits segment before '/' = port — drop it
        esac;;
    esac
  fi
  owner="${rest%%/*}"
  case "$owner" in
    ''|*[!a-z0-9-]*) echo ambiguous; return 0;;   # empty / unexpected chars
  esac
  local o
  for o in $ORG_OWNERS; do
    if [ "$owner" = "$o" ]; then echo org; return 0; fi
  done
  echo external
}
