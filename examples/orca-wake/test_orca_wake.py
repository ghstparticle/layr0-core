#!/usr/bin/env python3
"""Unit and integration tests for examples/orca-wake/layr0-orca-wake.py.

Run with:
  python3 examples/orca-wake/test_orca_wake.py
  python3 -m unittest discover -s examples/orca-wake
"""

import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "layr0-orca-wake.py")

SPEC = importlib.util.spec_from_file_location("layr0_orca_wake", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)

PINNED_DID = "did:webvh:QmPinnedPeer11111111111111111111111111111111:directory.example.com:agents:pinned"
UNPINNED_DID = "did:webvh:QmUnpinnedPeer2222222222222222222222222222:directory.example.com:agents:unpinned"
HOSTILE_DID = "did:key:zEvil$(touch pwned)`id`;echo LEAK_DID"

SECRETS = {
    "LAYR0_SIGNING_KEY": "secret-signing-key",
    "PROOFNET_SIGNING_KEY": "secret-legacy-key",
    "LAYR0_PROXY_AUTH_TOKEN": "secret-proxy-token",
    "LAYR0_WEBHOOK_SECRET": "secret-webhook",
    "LAYR0_WAKE_WEBHOOK_TOKEN": "secret-wake-token",
}

FAKE_LAYR0 = f"""#!{sys.executable}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "peeks.log"), "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"args": args, "env": dict(os.environ)}}) + "\\n")

with open(os.path.join(here, "inbox.json"), encoding="utf-8") as handle:
    inbox = json.load(handle)

if inbox.get("reject_after_boot_id") and "--after-boot-id" in args:
    sys.stderr.write("error: unexpected argument '--after-boot-id' found\\n")
    sys.exit(2)

if "error" in inbox:
    sys.exit(int(inbox["error"]))

after = int(args[args.index("--after-seq") + 1])
after_boot = args[args.index("--after-boot-id") + 1] if "--after-boot-id" in args else None
boot_id = inbox.get("daemon_boot_id")

# Simulate real layr0 daemon behavior:
# - If --after-boot-id is supplied and differs from boot_id, reset after=0.
# - If inbox.get("legacy_ignore_boot_id") is True, simulate an older layr0 binary that
#   ignores --after-boot-id and only checks seq < after.
if not inbox.get("legacy_ignore_boot_id"):
    if after_boot is not None and boot_id is not None and after_boot != boot_id:
        after = 0
if inbox["seq"] < after:
    after = 0

pending = inbox["pending"] if inbox["seq"] > after else []
out = {{"seq": inbox["seq"], "pending": pending}}
if boot_id is not None:
    out["daemon_boot_id"] = boot_id
print(json.dumps(out))
sys.exit(0 if pending else 3)
"""

FAKE_ORCA = f"""#!{sys.executable}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "wakes.log"), "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"args": sys.argv[1:], "env": dict(os.environ)}}) + "\\n")
print("ORCA_SECRET_OUTPUT", flush=True)
sys.exit(0)
"""


class PolicyParserTests(unittest.TestCase):
    def test_differential_valid_corpus_matches_tomllib(self):
        valid_corpus = [
            (
                "comments_tables_and_multiline",
                """
# Leading comment
allowed_http_hosts = ["directory.example.com"] # inline comment with # hash
max_ttl_secs = 86_400
allow_sealed_fallback = true
ratio = 1.5e2
hex_val = 0xDEAD_BEEF
oct_val = 0o755
bin_val = 0b1010_0101
"quoted.key" = "value"
inline = { a = 1, b = "two", c = [true, false] }
multi_basic = \"\"\"
hello
world\"\"\"
multi_lit = '''literal # not comment'''
allowed_peers = [
    # Comment inside array
    "did:webvh:QmOne:example.com:agents:alpha", # trailing comment
    'did:key:z6MkLiteralPeer11111111111111111111111', # literal string with # not comment
]

[nested]
allowed_peers = ["did:key:z6MkIgnoredNested1111111111111111111111"]

[[items]]
name = "item #1"
allowed_peers = ["did:key:z6MkIgnoredArrayTable11111111111111111"]
""",
                [
                    "did:webvh:QmOne:example.com:agents:alpha",
                    "did:key:z6MkLiteralPeer11111111111111111111111",
                ],
            ),
            ("empty_array", "allowed_peers = []\n", []),
            ("crlf_endings", 'allowed_peers = [\r\n  "did:key:z6MkCrlf111111111111111111111111",\r\n]\r\n', ["did:key:z6MkCrlf111111111111111111111111"]),
            (
                "escaped_backslash",
                'allowed_peers = ["did:webvh:QmEsc\\\\test:example.com"]\n',
                [r"did:webvh:QmEsc\test:example.com"],
            ),
            (
                "u2028_comment_injection_stays_inside_comment",
                '# comment\u2028"did:key:z6MkInjectedFromComment111111111111",\n'
                'allowed_peers = [\n'
                '  # comment\u2028"did:key:z6MkInjectedInsideArray11111111111",\n'
                '  "did:key:z6MkLegitOnly111111111111111111111111",\n'
                ']\n',
                ["did:key:z6MkLegitOnly111111111111111111111111"],
            ),
            (
                "u0085_comment_injection_stays_inside_comment",
                'allowed_peers = [\n'
                '  # comment\u0085"did:key:z6MkInjectedNel111111111111111111",\n'
                '  "did:key:z6MkLegitNel1111111111111111111111111",\n'
                ']\n',
                ["did:key:z6MkLegitNel1111111111111111111111111"],
            ),
        ]
        for label, sample, expected in valid_corpus:
            with self.subTest(label=label):
                fb = MOD.parse_policy_toml(sample, force_fallback=True)
                self.assertEqual(fb, ("allowlist" if expected else "open", expected, {}))
                if MOD.tomllib is not None:
                    tl = MOD.parse_policy_toml(sample, force_fallback=False)
                    self.assertEqual(fb, tl)

    def test_differential_malformed_corpus_fails_closed_identically(self):
        bad_samples = [
            "allowed_peers = [unquoted]\n",
            'allowed_peers = ["unterminated\n',
            'allowed_peers = ["ok"\n',
            'allowed_peers = "not-an-array"\n',
            "allowed_peers = [123]\n",
            "[unclosed_table\nallowed_peers = []\n",
            "[a b c]\nallowed_peers = []\n",
            "not a valid line\n",
            'allowed_peers = ["a"]\nallowed_peers = ["b"]\n',
            "x = foo bar\n",
            "x = 12abc\n",
            "x = [1 2 zz]\n",
            "x = [] junk\n",
            "x = 1\nx = 2\n",
            "x = 01\n",
            'x = "bad\\qescape"\n',
            'x = "ok" trailing\n',
            "x = { a = 1, }\n",
            "[dup]\na = 1\n[dup]\nb = 2\n",
            "allowed_peers = []\r# bare CR\n",
            'allowed_peers = [""]\n',
            'peer_mode = "closed"\n',
            'peer_mode = "Allowlist"\nallowed_peers = ["a"]\n',
            'peer_mode = ""\n',
            "peer_mode = true\n",
            'peer_mode = ["open"]\n',
            'peer_mode = "open"\nallowed_peers = ["a"]\n',
            'peer_mode = "open"\npeer_mode = "allowlist"\n',
        ]
        for sample in bad_samples:
            with self.subTest(sample=sample):
                with self.assertRaises(MOD.PolicyParseError):
                    MOD.parse_policy_toml(sample, force_fallback=True)
                if MOD.tomllib is not None:
                    with self.assertRaises(MOD.PolicyParseError):
                        MOD.parse_policy_toml(sample, force_fallback=False)

    def test_peer_mode_matches_the_daemon(self):
        cases = [
            ('peer_mode = "allowlist"\nallowed_peers = []\n', ("allowlist", [])),
            ('peer_mode = "allowlist"\n', ("allowlist", [])),
            ('peer_mode = "allowlist"\nallowed_peers = ["a"]\n', ("allowlist", ["a"])),
            ('peer_mode = "open"\nallowed_peers = []\n', ("open", [])),
            ("peer_mode = 'open'\n", ("open", [])),
            # Files from before peer_mode existed.
            ("", ("open", [])),
            ("allowed_peers = []\n", ("open", [])),
            ('allowed_peers = ["a"]\n', ("allowlist", ["a"])),
            # Only the top-level key counts.
            ('allowed_peers = ["a"]\n[nested]\npeer_mode = "open"\n', ("allowlist", ["a"])),
        ]
        for sample, expected in cases:
            for force_fallback in (True, False):
                with self.subTest(sample=sample, force_fallback=force_fallback):
                    parsed = MOD.parse_policy_toml(sample, force_fallback=force_fallback)
                    self.assertEqual(parsed, (*expected, {}))

    def test_leases_match_the_daemon(self):
        # The Rust test `policy_vectors_match_the_wake_script_and_the_mcp_server` runs the same file.
        with open(os.path.join(HERE, "policy_vectors.json"), encoding="utf-8") as handle:
            vectors = json.load(handle)
        peer = vectors["peer"]
        for vector in vectors["cases"]:
            for force_fallback in (True, False):
                with self.subTest(name=vector["name"], force_fallback=force_fallback):
                    with tempfile.TemporaryDirectory() as tmp:
                        path = os.path.join(tmp, "policy.toml")
                        with open(path, "w", encoding="utf-8", newline="") as handle:
                            handle.write(vector["toml"].replace("PEER", peer))

                        def wakes():
                            count, _ = MOD.filter_pending_by_policy(
                                [{"from": peer, "count": 1}],
                                tmp,
                                allow_unpinned=True,
                                force_fallback=force_fallback,
                                now=vectors["now"],
                            )
                            return count == 1

                        if vector["admitted"] is None:
                            self.assertRaises(MOD.PolicyParseError, wakes)
                        else:
                            self.assertEqual(wakes(), vector["admitted"])

    def test_bare_cr_on_disk_fails_closed_both_parsers(self):
        raw = (
            b'allowed_peers = [\n'
            b'  "did:key:zPinned",\n'
            b'  # comment\r"did:key:zUnpinned",\n'
            b']\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "policy.toml"), "wb") as handle:
                handle.write(raw)
            with self.assertRaises(MOD.PolicyParseError):
                MOD.load_policy(tmp, force_fallback=True)
            if MOD.tomllib is not None:
                with self.assertRaises(MOD.PolicyParseError):
                    MOD.load_policy(tmp, force_fallback=False)

    def test_deeply_nested_toml_fails_closed_without_recursion_error(self):
        deep = "x = " + ("[" * 1500) + ("]" * 1500) + "\n"
        with self.assertRaises(MOD.PolicyParseError):
            MOD.parse_policy_toml(deep, force_fallback=True)
        if MOD.tomllib is not None:
            with self.assertRaises(MOD.PolicyParseError):
                MOD.parse_policy_toml(deep, force_fallback=False)


class OrcaWakeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.state_dir = os.path.join(self.dir, "layr0-state")
        os.makedirs(self.state_dir, exist_ok=True)
        self.watcher_state = os.path.join(self.dir, "watcher", "state.json")
        self.sock_path = os.path.join(self.state_dir, "agent.sock")
        with open(self.sock_path, "w", encoding="utf-8") as handle:
            handle.write("sock-v1")
        self.layr0 = self._install("layr0", FAKE_LAYR0)
        self.orca = self._install("orca", FAKE_ORCA)
        self.set_inbox(0, [], daemon_boot_id="boot-1111")

    def _install(self, name, source):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)
        os.chmod(path, 0o755)
        return path

    def write_policy(self, text):
        with open(os.path.join(self.state_dir, "policy.toml"), "w", encoding="utf-8") as handle:
            handle.write(text)

    def write_policy_bytes(self, raw):
        with open(os.path.join(self.state_dir, "policy.toml"), "wb") as handle:
            handle.write(raw)

    def set_inbox(self, seq, pending, daemon_boot_id="boot-1111", **extra):
        payload = {"seq": seq, "pending": pending, **extra}
        if daemon_boot_id is not None:
            payload["daemon_boot_id"] = daemon_boot_id
        with open(os.path.join(self.dir, "inbox.json"), "w", encoding="utf-8") as handle:
            json.dump(payload, handle)

    def records(self, name):
        path = os.path.join(self.dir, name)
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def wakes(self):
        return self.records("wakes.log")

    def peeks(self):
        return self.records("peeks.log")

    def saved_state(self):
        if not os.path.exists(self.watcher_state):
            return None
        with open(self.watcher_state, encoding="utf-8") as handle:
            return json.load(handle)

    def run_once(self, *extra_args, env=None):
        argv = [
            sys.executable,
            SCRIPT,
            "--once",
            "--cooldown",
            "0",
            "--to",
            "bot:example-bot",
            "--state-dir",
            self.state_dir,
            "--state-file",
            self.watcher_state,
            *extra_args,
        ]
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ["PATH"],
                "HOME": self.dir,
                "LAYR0_BIN": self.layr0,
                "ORCA_BIN": self.orca,
                **(env or {}),
            },
            timeout=30,
        )
        self.assertEqual(proc.stdout, "")
        return proc.returncode, proc.stderr

    def test_pinned_peer_wakes_with_safe_body_and_no_reply_warning(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}", "{HOSTILE_DID}"]\n')
        self.set_inbox(
            2,
            [
                {"from": HOSTILE_DID, "count": 2},
                {"from": UNPINNED_DID, "count": 9},
            ],
            daemon_boot_id="boot-aaaa",
        )
        code, err = self.run_once(env=SECRETS)
        self.assertEqual(code, 0, err)
        self.assertIn("woke: count=2 exit=0", err)
        self.assertNotIn("ORCA_SECRET_OUTPUT", err)

        (wake,) = self.wakes()
        args = wake["args"]
        self.assertEqual(args[:3], ["orchestration", "send", "--from"])
        self.assertEqual(args[args.index("--to") + 1], "bot:example-bot")
        self.assertEqual(args[args.index("--type") + 1], "handoff")

        subject = args[args.index("--subject") + 1]
        body = args[args.index("--body") + 1]
        self.assertIn("2 encrypted messages waiting", subject)
        self.assertIn("layr0_receive", body)
        self.assertIn("layr0_send", body)
        self.assertIn("layr0 send", body)
        self.assertIn("untrusted_peer_data", body)
        self.assertIn("Do NOT use `orca orchestration reply`", body)

        # Zero untrusted peer DIDs, text, or secrets in wake args, stderr, or saved state.
        with open(self.watcher_state, encoding="utf-8") as handle:
            saved_text = handle.read()
        for blob in (json.dumps(args), err, saved_text):
            self.assertNotIn("Evil", blob)
            self.assertNotIn("LEAK_DID", blob)
            self.assertNotIn(PINNED_DID, blob)
            self.assertNotIn(UNPINNED_DID, blob)
            self.assertNotIn("secret-", blob)

        # Secret env vars stripped from both layr0 and orca children.
        for rec in (*self.peeks(), *self.wakes()):
            self.assertFalse(set(SECRETS) & set(rec["env"]))

        self.assertEqual(stat.S_IMODE(os.stat(self.watcher_state).st_mode), 0o600)

    def test_unpinned_peer_suppressed(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 3}])
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("suppressed unpinned peer", err)
        self.assertEqual(self.wakes(), [])

    def test_expired_lease_stops_wakes_until_it_is_renewed(self):
        def policy(expires_at, on_expiry):
            self.write_policy(
                f'peer_mode = "allowlist"\nallowed_peers = ["{PINNED_DID}"]\n'
                f'[peer_leases."{PINNED_DID}"]\n'
                f'expires_at = "{expires_at}"\non_expiry = "{on_expiry}"\n'
            )

        policy("2020-01-01T00:00:00Z", "deny")
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}])
        code, err = self.run_once(env={"LAYR0_WAKE_ALLOW_UNPINNED": "1"})
        self.assertEqual(code, 0, err)
        self.assertIn("lease in policy.toml expired", err)
        self.assertNotIn(PINNED_DID, err)
        self.assertEqual(self.wakes(), [])

        policy("2020-01-01T00:00:00Z", "demote")
        self.set_inbox(2, [{"from": PINNED_DID, "count": 1}])
        self.run_once()
        self.assertEqual(len(self.wakes()), 1)

        policy("2999-01-01T00:00:00Z", "deny")
        self.set_inbox(3, [{"from": PINNED_DID, "count": 1}])
        self.run_once()
        self.assertEqual(len(self.wakes()), 2)

    def test_empty_allowed_peers_fail_closed_by_default(self):
        self.write_policy("allowed_peers = []\n")
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 1}])
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("fail-closed: allowed_peers is empty", err)
        self.assertEqual(self.wakes(), [])

    def test_missing_policy_toml_fail_closed_by_default(self):
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 1}])
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("fail-closed: allowed_peers is empty", err)
        self.assertEqual(self.wakes(), [])

    def test_bootstrap_override_allows_empty_allowed_peers(self):
        self.write_policy("allowed_peers = []\n")
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 1}])
        code, err = self.run_once(env={"LAYR0_WAKE_ALLOW_UNPINNED": "1"})
        self.assertEqual(code, 0, err)
        self.assertIn("woke: count=1 exit=0", err)
        self.assertEqual(len(self.wakes()), 1)

    def test_explicit_empty_allowlist_wakes_for_nobody_even_with_override(self):
        self.write_policy('peer_mode = "allowlist"\nallowed_peers = []\n')
        for seq, env in enumerate(({}, {"LAYR0_WAKE_ALLOW_UNPINNED": "1"}), start=1):
            self.set_inbox(seq, [{"from": UNPINNED_DID, "count": 1}])
            code, err = self.run_once(env=env)
            self.assertEqual(code, 0, err)
            self.assertIn("fail-closed: peer_mode is allowlist", err)
        self.assertEqual(self.wakes(), [])

    def test_explicit_allowlist_wakes_only_for_listed_peers(self):
        self.write_policy(f'peer_mode = "allowlist"\nallowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 3}, {"from": PINNED_DID, "count": 1}])
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("woke: count=1 exit=0", err)

    def test_explicit_open_wakes_only_with_override(self):
        self.write_policy('peer_mode = "open"\nallowed_peers = []\n')
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 1}])
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("fail-closed: allowed_peers is empty", err)
        self.assertEqual(self.wakes(), [])
        self.set_inbox(2, [{"from": UNPINNED_DID, "count": 1}])
        code, err = self.run_once(env={"LAYR0_WAKE_ALLOW_UNPINNED": "1"})
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wakes()), 1)

    def test_contradictory_or_unknown_peer_mode_fails_closed_and_keeps_seq(self):
        for policy in (
            f'peer_mode = "open"\nallowed_peers = ["{PINNED_DID}"]\n',
            f'peer_mode = "closed"\nallowed_peers = ["{PINNED_DID}"]\n',
        ):
            with self.subTest(policy=policy):
                self.write_policy(policy)
                self.set_inbox(1, [{"from": PINNED_DID, "count": 1}])
                code, err = self.run_once(env={"LAYR0_WAKE_ALLOW_UNPINNED": "1"})
                self.assertEqual(code, 1, err)
                self.assertIn("fail-closed:", err)
                self.assertEqual(self.wakes(), [])
                saved = self.saved_state()
                self.assertTrue(saved is None or saved["seq"] == 0, saved)

    def test_malformed_policy_fails_closed_does_not_advance_seq_and_recovers_after_repair(self):
        # 1. Pinned mail arrives while policy.toml is malformed (even with bootstrap override).
        self.write_policy('allowed_peers = ["unterminated\n')
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id="boot-1111")
        code, err = self.run_once(env={"LAYR0_WAKE_ALLOW_UNPINNED": "1"})
        self.assertEqual(code, 1, err)
        self.assertIn("fail-closed:", err)
        self.assertEqual(self.wakes(), [])
        # seq MUST NOT advance past 0 while policy.toml is malformed.
        saved = self.saved_state()
        self.assertTrue(saved is None or saved["seq"] == 0, saved)

        # 2. Repair policy.toml -> next check wakes cleanly for the waiting pinned mail!
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("woke: count=1 exit=0", err)
        self.assertEqual(len(self.wakes()), 1)

    def test_non_utf8_policy_toml_fails_closed_without_traceback(self):
        self.write_policy_bytes(b"\xff\xfe\x00\x80")
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}])
        code, err = self.run_once(env={"LAYR0_WAKE_ALLOW_UNPINNED": "1"})
        self.assertEqual(code, 1, err)
        self.assertIn("fail-closed: non-UTF-8 policy.toml", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(self.wakes(), [])

    def test_rollback_rejecting_after_boot_id_clears_daemon_id_and_recovers(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        # Boot 1 with new layr0 supporting daemon_boot_id.
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id="boot-1111")
        self.assertEqual(self.run_once()[0], 0)
        self.assertEqual(len(self.wakes()), 1)
        self.assertEqual(self.saved_state()["daemon_id"], "boot:boot-1111")

        # Roll back to older layr0 CLI/daemon that rejects --after-boot-id (exit 2).
        self.set_inbox(
            2,
            [{"from": PINNED_DID, "count": 1}],
            daemon_boot_id=None,
            reject_after_boot_id=True,
        )
        code1, _ = self.run_once()
        self.assertEqual(code1, 1)
        # PeekError MUST clear both seq and daemon_id so the next run omits --after-boot-id.
        saved = self.saved_state()
        self.assertEqual(saved["seq"], 0)
        self.assertIsNone(saved["daemon_id"])

        code2, err2 = self.run_once()
        self.assertEqual(code2, 0, err2)
        self.assertEqual(len(self.wakes()), 2)
        self.assertNotIn("--after-boot-id", self.peeks()[-1]["args"])

    def test_explicit_state_dir_beats_layr0_agent_socket_env(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id=None)
        code, err = self.run_once(env={"LAYR0_AGENT_SOCKET": "/nonexistent/other/agent.sock"})
        self.assertEqual(code, 0, err)
        # Child layr0 invocation must not inherit conflicting LAYR0_AGENT_SOCKET.
        self.assertNotIn("LAYR0_AGENT_SOCKET", self.peeks()[-1]["env"])

    def test_daemon_restart_seq_1_to_seq_1_wakes_via_boot_id(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')

        # Boot 1: first message arrives at seq=1 -> wakes and saves seq=1, daemon_id=boot:boot-1111
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id="boot-1111")
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wakes()), 1)

        # Same boot, same seq=1 -> already announced, must NOT wake again.
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wakes()), 1)

        # Boot 2: daemon restarts (new daemon_boot_id) and receives a brand-new message at seq=1!
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id="boot-2222")
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wakes()), 2)
        self.assertIn("layr0 agent restarted; resetting seq=0", err)

    def test_daemon_restart_seq_1_to_seq_1_wakes_even_with_legacy_boot_id_filter(self):
        """Even if layr0 ignores --after-boot-id, changed daemon_boot_id forces an immediate re-peek."""
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(
            1,
            [{"from": PINNED_DID, "count": 1}],
            daemon_boot_id="boot-1111",
            legacy_ignore_boot_id=True,
        )
        self.assertEqual(self.run_once()[0], 0)
        self.assertEqual(len(self.wakes()), 1)

        self.set_inbox(
            1,
            [{"from": PINNED_DID, "count": 1}],
            daemon_boot_id="boot-2222",
            legacy_ignore_boot_id=True,
        )
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wakes()), 2)

    def test_daemon_restart_seq_1_to_seq_1_wakes_via_socket_stat_fallback(self):
        """Without daemon_boot_id, recreating agent.sock (new inode/ctime) resets seq=0."""
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id=None)
        self.assertEqual(self.run_once()[0], 0)
        self.assertEqual(len(self.wakes()), 1)

        # Replace agent.sock with a fresh file (new inode/ctime, like daemon restart).
        os.unlink(self.sock_path)
        new_sock = self.sock_path + ".new"
        with open(new_sock, "w", encoding="utf-8") as handle:
            handle.write("sock-v2")
        os.replace(new_sock, self.sock_path)

        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertIn("agent.sock changed; resetting seq=0", err)
        self.assertEqual(len(self.wakes()), 2)

    def test_socket_drop_resets_seq_for_next_boot(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id=None)
        self.assertEqual(self.run_once()[0], 0)
        self.assertEqual(len(self.wakes()), 1)

        # Daemon exits / socket drops -> peek fails with exit 1, watcher resets seq=0.
        self.set_inbox(0, [], daemon_boot_id=None, error=1)
        code, _ = self.run_once()
        self.assertEqual(code, 1)

        # Daemon comes back with seq=1 -> wakes even if socket stat wasn't changed.
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}], daemon_boot_id=None)
        code, err = self.run_once()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.wakes()), 2)

    def test_bare_cr_comment_escape_on_disk_fails_closed_and_does_not_wake(self):
        raw = (
            f'allowed_peers = [\n'
            f'  "{PINNED_DID}",\n'
            f'  # comment\r"{UNPINNED_DID}",\n'
            f']\n'
        ).encode("utf-8")
        with open(os.path.join(self.state_dir, "policy.toml"), "wb") as handle:
            handle.write(raw)
        self.set_inbox(1, [{"from": UNPINNED_DID, "count": 1}])
        code, err = self.run_once()
        self.assertEqual(code, 1, err)
        self.assertIn("bare CR", err)
        self.assertEqual(self.wakes(), [])

    def test_missing_target_exits_2(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--once", "--state-dir", self.state_dir],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ["PATH"],
                "HOME": self.dir,
                "LAYR0_BIN": self.layr0,
                "ORCA_BIN": self.orca,
            },
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)

    def test_ipc_token_reaches_layr0_but_not_orca(self):
        self.write_policy(f'allowed_peers = ["{PINNED_DID}"]\n')
        self.set_inbox(1, [{"from": PINNED_DID, "count": 1}])
        code, err = self.run_once(env={"LAYR0_IPC_TOKEN": "ab" * 32})
        self.assertEqual(code, 0, err)
        self.assertEqual(self.peeks()[0]["env"]["LAYR0_IPC_TOKEN"], "ab" * 32)
        self.assertNotIn("ab" * 32, " ".join(self.peeks()[0]["args"]) + err)
        self.assertNotIn("ab" * 32, json.dumps(self.wakes()))

        self.set_inbox(2, [{"from": PINNED_DID, "count": 1}])
        code, err = self.run_once("--ipc-token-file", "/run/t", env={"LAYR0_IPC_TOKEN": "ab" * 32})
        self.assertEqual(code, 0, err)
        self.assertEqual(self.peeks()[1]["env"]["LAYR0_IPC_TOKEN_FILE"], "/run/t")
        self.assertNotIn("LAYR0_IPC_TOKEN", self.peeks()[1]["env"])
        self.assertNotIn("LAYR0_IPC_TOKEN_FILE", self.wakes()[1]["env"])


# Answers from `<state-dir>/inbox.json`, and blocks like the real one while nothing is new.
FAKE_PROFILE_LAYR0 = f"""#!{sys.executable}
import json, os, sys, time
args = sys.argv[1:]
state_dir = args[args.index("--state-dir") + 1]
with open(os.path.join(state_dir, "peeks.log"), "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"args": args, "env": dict(os.environ), "at": time.time()}}) + "\\n")
after = int(args[args.index("--after-seq") + 1])
deadline = time.time() + float(args[args.index("--timeout") + 1])
while True:
    try:
        with open(os.path.join(state_dir, "inbox.json"), encoding="utf-8") as handle:
            inbox = json.load(handle)
    except ValueError:
        continue
    if "error" in inbox:
        sys.stderr.write("PEER_TEXT")
        sys.exit(inbox["error"])
    pending = inbox["pending"] if inbox["seq"] > after else []
    if pending or time.time() >= deadline:
        break
    time.sleep(0.05)
print(json.dumps({{"seq": inbox["seq"], "daemon_boot_id": "boot", "pending": pending}}))
sys.exit(0 if pending else 3)
"""


class ProfilesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = os.path.realpath(self._tmp.name)
        self.config = os.path.join(self.dir, "wake-profiles.toml")
        for name, source in (("layr0", FAKE_PROFILE_LAYR0), ("orca", FAKE_ORCA)):
            path = os.path.join(self.dir, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(source)
            os.chmod(path, 0o755)
        for name in ("alpha", "beta", "gamma"):
            os.makedirs(os.path.join(self.dir, name))
            self.write(name, "policy.toml", f'allowed_peers = ["{PINNED_DID}"]\n')
            self.inbox(name, 0)

    def write(self, name, file, text):
        path = os.path.join(self.dir, name, file)
        with open(path + ".new", "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(path + ".new", path)

    def inbox(self, name, seq, sender=PINNED_DID, **extra):
        pending = [{"from": sender, "count": seq}] if seq else []
        self.write(name, "inbox.json", json.dumps({"seq": seq, "pending": pending, **extra}))

    def entry(self, name, extra=""):
        return (
            f'[[profiles]]\nname = "{name}"\nto = "bot:{name}"\n'
            f'state_dir = "{self.dir}/{name}"\ncooldown = 0\n{extra}\n'
        )

    def write_config(self, *entries, mode=0o600):
        with open(self.config, "w", encoding="utf-8") as handle:
            handle.write("version = 1\n" + "".join(entries))
        os.chmod(self.config, mode)

    def start(self, *args, env=None):
        with open(os.path.join(self.dir, "stderr.log"), "wb") as stderr:
            child = subprocess.Popen(
                [sys.executable, SCRIPT, "--config", self.config, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
                env={
                    "PATH": os.environ["PATH"],
                    "HOME": self.dir,
                    "LAYR0_BIN": os.path.join(self.dir, "layr0"),
                    "ORCA_BIN": os.path.join(self.dir, "orca"),
                    **(env or {}),
                },
            )
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        return child

    def run_to_end(self, *args, env=None):
        return self.start(*args, env=env).wait(30), self.stderr()

    def stderr(self):
        with open(os.path.join(self.dir, "stderr.log"), encoding="utf-8") as handle:
            return handle.read()

    def records(self, *path):
        try:
            with open(os.path.join(self.dir, *path), encoding="utf-8") as handle:
                return [json.loads(line) for line in handle if line.endswith("\n")]
        except FileNotFoundError:
            return []

    def woken(self):
        targets = [record["args"][record["args"].index("--to") + 1] for record in self.records("wakes.log")]
        return sorted(target.split(":")[1] for target in targets)

    def until(self, check, what):
        deadline = time.time() + 15
        while not check():
            self.assertLess(time.time(), deadline, f"{what}: {self.stderr()}")
            time.sleep(0.02)

    def test_each_profile_wakes_its_own_bot_under_its_own_policy(self):
        token = os.path.join(self.dir, "alpha", "ipc.token")
        with open(token, "w", encoding="utf-8") as handle:
            handle.write("ab" * 32)
        self.write_config(
            self.entry("alpha", f'ipc_token_file = "{token}"'), self.entry("beta"), self.entry("gamma")
        )
        self.inbox("alpha", 2)
        self.inbox("beta", 1, sender=UNPINNED_DID)
        self.inbox("gamma", 1)
        self.write("gamma", "policy.toml", "peer_mode = [broken")
        # A variable that is meant for one agent must not reach the profiles.
        env = {
            **SECRETS,
            "LAYR0_AGENT_SOCKET": "/wrong.sock",
            "LAYR0_IPC_TOKEN": "cd" * 32,
            "LAYR0_WAKE_ALLOW_UNPINNED": "1",
        }
        code, err = self.run_to_end("--once", env=env)
        self.assertEqual(code, 1, err)  # gamma
        self.assertEqual(self.woken(), ["alpha"])
        self.assertIn("layr0-orca-wake[gamma]: fail-closed: ", err)
        self.assertIn("layr0-orca-wake[beta]: suppressed unpinned", err)

        wake = self.records("wakes.log")[0]
        self.assertIn("2 encrypted messages", " ".join(wake["args"]))
        peek = {name: self.records(name, "peeks.log")[0] for name in ("alpha", "beta")}
        self.assertEqual(peek["alpha"]["env"]["LAYR0_IPC_TOKEN_FILE"], token)
        self.assertNotIn("LAYR0_IPC_TOKEN_FILE", peek["beta"]["env"])
        self.assertNotIn("LAYR0_AGENT_SOCKET", peek["beta"]["env"])
        for record in (wake, *peek.values()):
            self.assertNotIn("LAYR0_IPC_TOKEN", record["env"])
            for secret in SECRETS:
                self.assertNotIn(secret, record["env"])
        self.assertNotIn("LAYR0_IPC_TOKEN_FILE", wake["env"])
        everything = err + json.dumps([wake["args"], peek["alpha"]["args"]])
        for text in ("ab" * 32, "cd" * 32):
            self.assertNotIn(text, everything)
        for did in (PINNED_DID, UNPINNED_DID):
            self.assertNotIn(did, err + json.dumps(wake))

    def test_a_failing_profile_backs_off_and_does_not_delay_the_others(self):
        self.write_config(self.entry("alpha"), self.entry("beta"))
        self.inbox("beta", 0, error=1)
        child = self.start()
        self.until(lambda: self.records("beta", "peeks.log"), "beta peeks")
        for seq in (1, 2, 3):
            started = time.time()
            self.inbox("alpha", seq)
            self.until(lambda: len(self.woken()) == seq, f"wake {seq}")
            self.assertLess(time.time() - started, 3)
        self.assertEqual(self.woken(), ["alpha"] * 3)
        self.assertLessEqual(len(self.records("beta", "peeks.log")), 5)
        self.assertNotIn("PEER_TEXT", self.stderr())

        self.inbox("beta", 1)
        self.until(lambda: "[beta]: woke" in self.stderr(), "beta recovers")
        started = time.time()
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(10), 0)
        self.assertLess(time.time() - started, 4)
        saved = os.path.join(self.dir, ".local", "state", "layr0-orca-wake", "profiles")
        for name, seq in (("alpha", 3), ("beta", 1)):
            with open(os.path.join(saved, f"{name}.json"), encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["seq"], seq)

    def test_sighup_applies_a_valid_file_and_ignores_an_invalid_one(self):
        self.write_config(self.entry("alpha"), self.entry("beta"))
        child = self.start()

        def peeks(name):
            return len(self.records(name, "peeks.log"))

        def reload(expected):
            seen = self.stderr().count(expected)
            child.send_signal(signal.SIGHUP)
            self.until(lambda: self.stderr().count(expected) > seen, expected)

        self.until(lambda: peeks("alpha") and peeks("beta"), "both start")
        self.write_config(self.entry("alpha"), "[[profiles]\n")
        reload("reload refused")
        self.write_config(self.entry("alpha"), mode=0o666)
        reload("reload refused")
        self.inbox("beta", 1)
        self.until(lambda: self.woken() == ["beta"], "beta still runs")

        self.write_config(self.entry("alpha"), self.entry("gamma"))
        reload("reloaded: 1 stopped, 1 started, 2 running")
        self.assertEqual(peeks("alpha"), 1)  # Its first peek is still open.
        self.inbox("beta", 2)
        self.inbox("gamma", 1)
        self.until(lambda: "gamma" in self.woken(), "gamma starts")
        self.assertEqual(self.woken(), ["beta", "gamma"])

        # The state file of beta is free again.
        self.write_config(self.entry("alpha"), self.entry("beta"))
        reload("reloaded: 1 stopped, 1 started, 2 running")
        self.until(lambda: self.woken() == ["beta", "beta", "gamma"], "beta returns")
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(10), 0)

    def test_a_signal_burst_neither_raises_nor_loses_the_stop_request(self):
        numbers = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        before = [signal.getsignal(number) for number in numbers]
        signals = MOD.ProfileSignals()
        try:
            signals.handle(signal.SIGHUP, None)
            signals.handle(signal.SIGHUP, None)
            self.assertTrue(signals.wait_for_reload())
            with self.assertRaises(BlockingIOError):  # Fill the pipe.
                while True:
                    os.write(signals.notify, b"x" * 512)
            while True:
                try:
                    os.write(signals.notify, b"x")
                except BlockingIOError:
                    break
            signals.handle(signal.SIGHUP, None)
            signals.handle(signal.SIGTERM, None)
            self.assertFalse(signals.wait_for_reload())
        finally:
            signals.close()
        self.assertEqual([signal.getsignal(number) for number in numbers], before)
        for fd in (signals.received, signals.notify):
            self.assertRaises(OSError, os.fstat, fd)

        self.write_config(self.entry("alpha"))
        child = self.start()
        self.until(lambda: self.records("alpha", "peeks.log"), "alpha starts")
        for _ in range(500):
            child.send_signal(signal.SIGHUP)
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(15), 0, self.stderr())
        self.assertNotIn("Traceback", self.stderr())

    def test_an_error_in_the_signal_loop_still_stops_the_workers(self):
        self.write_config(*(
            self.entry(name, f'state_file = "{self.dir}/{name}.json"')
            for name in ("alpha", "beta")
        ))
        options = MOD.argparse.Namespace(
            config=self.config,
            once=False,
            layr0=os.path.join(self.dir, "layr0"),
            orca=os.path.join(self.dir, "orca"),
        )
        created = []

        def signals():
            created.append(signals_class())
            return created[0]

        def log(message):
            if message.startswith("watching"):
                running = {thread.name for thread in threading.enumerate()}
                self.assertLessEqual({"alpha", "beta"}, running)
                os.kill(os.getpid(), signal.SIGHUP)

        signals_class = MOD.ProfileSignals
        before = signal.getsignal(signal.SIGHUP)
        with mock.patch.object(MOD, "ProfileSignals", signals), \
                mock.patch.object(MOD, "log", log), \
                mock.patch.object(MOD, "reload_workers", side_effect=RuntimeError("reload")):
            self.assertRaisesRegex(RuntimeError, "reload", MOD.run_profiles, options)
        running = {thread.name for thread in threading.enumerate()}
        self.assertFalse(running & {"alpha", "beta"})
        self.assertEqual(signal.getsignal(signal.SIGHUP), before)
        for fd in (created[0].received, created[0].notify):
            self.assertRaises(OSError, os.fstat, fd)

    def test_invalid_configurations_are_refused(self):
        alpha, beta = self.entry("alpha"), self.entry("beta")
        os.symlink(os.path.join(self.dir, "alpha"), os.path.join(self.dir, "link"))
        cases = [
            ([], "no [[profiles]]"),
            ([alpha, alpha], "this name"),
            ([alpha, beta.replace("/beta", "/alpha")], "this state_dir"),
            ([alpha, beta.replace("/beta", "/link")], "this state_dir"),
            ([alpha + 'state_file = "/s"\n', beta + 'state_file = "/s"\n'], "this state_file"),
            ([alpha + 'socket = "/s"\n', beta + 'socket = "/s"\n'], "this socket"),
            ([alpha, beta + f'socket = "{self.dir}/link/agent.sock"\n'], "this socket"),
            ([alpha + "surprise = 1\n"], "surprise"),
            ([alpha + 'version = "x"\n'], "version"),
            ([alpha.replace('"alpha"', '"Alpha"')], "name must match"),
            ([alpha.replace(f"{self.dir}/", "")], "state_dir must be an absolute path"),
            ([alpha.replace('to = "bot:alpha"\n', "")], "to is missing"),
            ([alpha.replace("cooldown = 0", "cooldown = true")], "cooldown"),
            ([alpha.replace("cooldown = 0", "cooldown = nan")], "cooldown"),
            (["profiles = 1\n"], "no [[profiles]]"),
            (["broken"], "not valid TOML"),
        ]
        programs = MOD.argparse.Namespace(layr0="layr0", orca="orca")
        for entries, expected in cases:
            self.write_config(*entries)
            for force_fallback in (True, False):
                with self.subTest(expected=expected, force_fallback=force_fallback):
                    with self.assertRaises(MOD.ConfigError) as caught:
                        MOD.load_config(self.config, programs, force_fallback=force_fallback)
                    self.assertIn(expected, str(caught.exception))

        for mode in (0o620, 0o602, 0o666):
            self.write_config(alpha, mode=mode)
            self.assertRaises(MOD.ConfigError, MOD.load_config, self.config, programs)
        self.write_config(alpha, mode=0o644)
        self.assertEqual(list(MOD.load_config(self.config, programs)), ["alpha"])
        link = os.path.join(self.dir, "config-link.toml")
        os.symlink(self.config, link)
        self.assertRaises(MOD.ConfigError, MOD.load_config, link, programs)

        self.write_config()
        self.assertEqual(self.run_to_end()[0], 2)
        self.assertEqual(self.run_to_end("--to", "bot:x")[0], 2)
        self.assertEqual(self.records("wakes.log"), [])


if __name__ == "__main__":
    unittest.main()
