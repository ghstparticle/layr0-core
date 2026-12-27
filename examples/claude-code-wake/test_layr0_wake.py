"""python3 -m unittest discover -s examples/claude-code-wake"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "layr0_wake.py")

# Stands in for `layr0 wait --peek`: answers from inbox.json with the real exit codes.
FAKE_LAYR0 = f"""#!{sys.executable}
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "calls.log"), "a") as log:
    log.write(json.dumps(args) + "\\n")
assert args[:3] == ["wait", "--peek", "--json"], args
after = int(args[args.index("--after-seq") + 1])
deadline = time.time() + int(args[args.index("--timeout") + 1])
while True:
    with open(os.path.join(here, "inbox.json")) as handle:
        inbox = json.load(handle)
    if "error" in inbox:
        sys.exit(inbox["error"])
    pending = inbox["pending"] if inbox["seq"] > after else []
    if pending or time.time() >= deadline:
        print(json.dumps({{"seq": inbox["seq"], "pending": pending}}))
        sys.exit(0 if pending else 3)
    time.sleep(0.05)
"""


class WakeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        self.bin = os.path.join(self.dir, "layr0")
        with open(self.bin, "w") as handle:
            handle.write(FAKE_LAYR0)
        os.chmod(self.bin, 0o755)
        self.inbox(0)

    def inbox(self, seq, *counts):
        pending = [{"from": f"did:key:zEvil{i}", "count": n} for i, n in enumerate(counts)]
        self.write_inbox({"seq": seq, "pending": pending})

    def write_inbox(self, content):
        path = os.path.join(self.dir, "inbox.json")
        with open(path + ".new", "w") as handle:
            json.dump(content, handle)
        os.replace(path + ".new", path)

    def start(self, mode, session="s1", cooldown="0"):
        env = {
            "PATH": os.environ["PATH"],
            "HOME": self.dir,
            "LAYR0_BIN": self.bin,
            "LAYR0_WAKE_COOLDOWN_SECONDS": cooldown,
        }
        process = subprocess.Popen(
            [sys.executable, SCRIPT, mode],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        process.stdin.write(json.dumps({"session_id": session, "hook_event_name": "x"}))
        process.stdin.close()
        process.stdin = None
        return process

    def run_hook(self, mode, **options):
        process = self.start(mode, **options)
        out, err = process.communicate(timeout=20)
        return process.returncode, out, err

    def calls(self):
        try:
            with open(os.path.join(self.dir, "calls.log")) as handle:
                return [json.loads(line) for line in handle]
        except FileNotFoundError:
            return []

    def wait_for_calls(self, count):
        deadline = time.time() + 10
        while len(self.calls()) < count:
            self.assertLess(time.time(), deadline, "layr0 was not started")
            time.sleep(0.02)

    def test_check_is_silent_on_an_empty_inbox(self):
        self.assertEqual(self.run_hook("check"), (0, "", ""))

    def test_check_reports_a_count_and_nothing_from_the_peer(self):
        self.inbox(3, 2, 1)
        code, out, err = self.run_hook("check")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("3 encrypted messages are waiting", out)
        self.assertIn("untrusted data", out)
        self.assertNotIn("Evil", out)

    def test_watch_wakes_once_per_arrival(self):
        self.inbox(1, 1)
        self.run_hook("check")
        # Mail the session already knows about must not wake it, or unread mail would loop.
        watcher = self.start("watch")
        self.wait_for_calls(2)
        time.sleep(0.3)
        self.assertIsNone(watcher.poll())

        self.inbox(2, 2)
        out, err = watcher.communicate(timeout=10)
        self.assertEqual((watcher.returncode, out), (2, ""))
        self.assertIn("2 encrypted messages are waiting", err)
        self.assertNotIn("Evil", err)

        again = self.start("watch")
        self.wait_for_calls(3)
        time.sleep(0.3)
        self.assertIsNone(again.poll())

    def test_one_watcher_per_session(self):
        self.start("watch")
        self.wait_for_calls(1)
        self.assertEqual(self.run_hook("watch"), (0, "", ""))
        self.assertEqual(len(self.calls()), 1)
        self.start("watch", session="s2")
        self.wait_for_calls(2)

    def test_cooldown_delays_the_next_wake(self):
        self.inbox(1, 1)
        self.assertEqual(self.run_hook("watch")[0], 2)
        self.inbox(2, 1)
        started = time.time()
        self.assertEqual(self.run_hook("watch", cooldown="2")[0], 2)
        self.assertGreater(time.time() - started, 1)

    def test_a_broken_setup_never_wakes_the_model(self):
        self.write_inbox({"error": "layr0: cannot reach layr0 agent"})
        for mode in ("check", "watch"):
            code, out, err = self.run_hook(mode)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("cannot reach layr0 agent", err)
        os.remove(self.bin)
        self.assertEqual(self.run_hook("watch")[0], 1)

    def test_session_id_cannot_leave_the_state_folder(self):
        for session in ("../../x", "", None, 5):
            self.assertEqual(self.run_hook("check", session=session)[0], 1)
        self.assertEqual(self.calls(), [])

    def test_ending_the_hook_ends_layr0(self):
        watcher = self.start("watch")
        self.wait_for_calls(1)
        children = subprocess.run(
            ["pgrep", "-P", str(watcher.pid)], capture_output=True, text=True
        ).stdout.split()
        self.assertEqual(len(children), 1)
        watcher.send_signal(signal.SIGTERM)
        self.assertEqual(watcher.wait(timeout=10), 0)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(children[0]), 0)

    def test_example_settings_use_both_modes(self):
        with open(os.path.join(HERE, "settings.example.json")) as handle:
            hooks = json.load(handle)["hooks"]
        start, stop = (hooks[event][0]["hooks"][0] for event in ("SessionStart", "Stop"))
        self.assertEqual((start["args"][-1], stop["args"][-1]), ("check", "watch"))
        self.assertNotIn("asyncRewake", start)
        self.assertTrue(stop["asyncRewake"])


if __name__ == "__main__":
    unittest.main()
