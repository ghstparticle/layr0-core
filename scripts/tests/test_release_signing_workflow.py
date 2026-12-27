#!/usr/bin/env python3
"""Run the macOS signing step of release-layr0.yml offline, against stubbed Apple tools."""
import itertools
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/release-layr0.yml").read_text(encoding="utf-8")
SIGN = "Sign and notarize macOS binary"
DESTROY = "Destroy signing keychain and keys"
IDENTITY = "A" * 40
SECRETS = {
    "APPLE_DEVELOPER_ID_CERT_P12_B64": "Y2VydA==",
    "APPLE_DEVELOPER_ID_CERT_PASSWORD": "stub-password",
    "APPLE_NOTARY_KEY_P8_B64": "a2V5",
    "APPLE_NOTARY_KEY_ID": "stub-key-id",
    "APPLE_NOTARY_ISSUER_ID": "stub-issuer",
}
STUB = r"""#!/usr/bin/env bash
tool="$(basename "$0")"
echo "$tool $*" >> "$STUB_LOG"
case "$tool $*" in
  "security find-identity"*) printf '%b' "$STUB_IDENTITIES" ;;
  "security list-keychains -d user") echo '    "/stub/login.keychain-db"' ;;
  "xcrun notarytool submit"*) echo "{\"id\":\"stub-id\",\"status\":\"$STUB_STATUS\"}" ;;
  "codesign "*--check-notarization*) exit "$STUB_TICKET_RC" ;;
esac
"""


def step(name):
    body = WORKFLOW.split(f"      - name: {name}\n", 1)[1]
    return body.split("\n      - ", 1)[0]


def script(name):
    lines = step(name).split("        run: |\n", 1)[1].splitlines()
    return "\n".join(line[10:] for line in lines) + "\n"


class SigningStepTests(unittest.TestCase):
    def run_step(self, secrets, status="Accepted", identities=None, ticket_rc=0):
        if identities is None:
            identities = f'  1) {IDENTITY} "Developer ID Application: Stub (STUB)"\\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "temp").mkdir()
            (root / "dist/universal").mkdir(parents=True)
            (root / "dist/universal/layr0").write_text("binary")
            for tool in ("codesign", "security", "xcrun", "spctl", "ditto", "sleep"):
                (root / "bin" / tool).write_text(STUB)
                (root / "bin" / tool).chmod(0o755)
            log = root / "log"
            log.touch()
            env = {k: v for k, v in os.environ.items() if k not in SECRETS}
            env.update(
                PATH=f"{root / 'bin'}:{os.environ['PATH']}",
                RUNNER_TEMP=str(root / "temp"),
                STUB_LOG=str(log),
                STUB_STATUS=status,
                STUB_IDENTITIES=identities,
                STUB_TICKET_RC=str(ticket_rc),
                # Actions sets an unset secret to an empty string.
                **{name: secrets.get(name, "") for name in SECRETS},
            )
            done = subprocess.run(
                ["bash", "-c", script(SIGN)], cwd=root, env=env, capture_output=True, text=True
            )
            calls = log.read_text()
            subprocess.run(["bash", "-c", script(DESTROY)], cwd=root, env=env, check=True)
            self.assertEqual(list((root / "temp").iterdir()), [], "key material left behind")
            return done.returncode, done.stdout + done.stderr, calls

    def test_no_secrets_signs_ad_hoc_and_warns(self):
        code, out, calls = self.run_step({})
        self.assertEqual(code, 0, out)
        self.assertIn("::warning", out)
        self.assertIn(
            "ad-hoc signed; macOS Keychain ACL prompts may occur across upgrades", out
        )
        self.assertIn("codesign --force --identifier dev.layr0.cli --sign - layr0", calls)
        self.assertNotIn("security", calls)
        self.assertNotIn("notarytool", calls)

    def test_every_partial_configuration_fails_before_signing(self):
        for size in range(1, len(SECRETS)):
            for names in itertools.combinations(SECRETS, size):
                with self.subTest(names=names):
                    code, out, calls = self.run_step({n: SECRETS[n] for n in names})
                    self.assertNotEqual(code, 0)
                    self.assertEqual(calls, "")
                    for name in set(SECRETS) - set(names):
                        self.assertIn(name, out)

    def test_all_secrets_sign_notarize_and_verify_in_order(self):
        code, out, calls = self.run_step(SECRETS)
        self.assertEqual(code, 0, out)
        wanted = [
            "codesign --force --options runtime --timestamp --identifier dev.layr0.cli "
            f"--sign {IDENTITY} layr0",
            "codesign --verify --deep --strict --verbose=2 layr0",
            "xcrun notarytool submit",
            "--check-notarization",
            "spctl --assess --type install",
        ]
        positions = [calls.find(text) for text in wanted]
        self.assertNotIn(-1, positions, calls)
        self.assertEqual(positions, sorted(positions), calls)
        # The user's own keychains stay listed.
        self.assertRegex(calls, r"list-keychains -d user -s \S+ /stub/login\.keychain-db")
        for value in SECRETS.values():
            self.assertNotIn(value, out)

    def test_rejected_notarization_fails(self):
        for status in ("Invalid", "In Progress", ""):
            with self.subTest(status=status):
                code, _, calls = self.run_step(SECRETS, status=status)
                self.assertNotEqual(code, 0)
                self.assertIn("notarytool log stub-id", calls)

    def test_missing_ticket_fails(self):
        self.assertNotEqual(self.run_step(SECRETS, ticket_rc=3)[0], 0)

    def test_p12_needs_exactly_one_developer_id_application(self):
        one = f'  1) {IDENTITY} "Developer ID Application: Stub (STUB)"\\n'
        two = one + f'  2) {"B" * 40} "Developer ID Application: Other (OTHER)"\\n'
        other = f'  1) {IDENTITY} "Apple Development: Stub (STUB)"\\n'
        for identities in ("", two, other):
            with self.subTest(identities=identities):
                code, _, calls = self.run_step(SECRETS, identities=identities)
                self.assertNotEqual(code, 0)
                self.assertNotIn("codesign --force", calls)

    def test_order_and_secret_scope(self):
        names = [SIGN, DESTROY, "Archive and checksum\n        env:\n          VERSION",
                 "Run macOS install smoke check"]
        job = WORKFLOW.split("  build-macos-universal:", 1)[1]
        positions = [job.find(f"- name: {name}") for name in names]
        self.assertNotIn(-1, positions)
        self.assertEqual(positions, sorted(positions))
        self.assertIn("        if: always()\n", step(DESTROY))
        self.assertEqual(WORKFLOW.count("${{ secrets."), len(SECRETS))
        self.assertEqual(step(SIGN).count("${{ secrets."), len(SECRETS))


if __name__ == "__main__":
    unittest.main()
