"""python3 -m unittest discover -s examples/exec-wake"""

import http.server
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "layr0_exec_wake.py")
REAL_LAYR0 = os.environ.get("LAYR0_TEST_BIN") or shutil.which("layr0")
SECRETS = {
    "LAYR0_SIGNING_KEY": "sekrit-1",
    "PROOFNET_SIGNING_KEY": "sekrit-2",
    "LAYR0_PROXY_AUTH_TOKEN": "sekrit-3",
    "LAYR0_WEBHOOK_SECRET": "sekrit-4",
    "LAYR0_WAKE_WEBHOOK_TOKEN": "sekrit-5",
}
EVIL = "did:key:zEvil$(touch pwned)`touch pwned`;touch pwned"

# Stands in for `layr0 wait --peek`: answers from inbox.json with the real exit codes.
FAKE_LAYR0 = f"""#!{sys.executable}
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "peeks.log"), "a") as log:
    log.write(json.dumps({{"pid": os.getpid(), "args": args, "env": dict(os.environ)}}) + "\\n")
assert args[:3] == ["wait", "--peek", "--json"], args
after = int(args[args.index("--after-seq") + 1])
deadline = time.time() + int(args[args.index("--timeout") + 1])
while True:
    with open(os.path.join(here, "inbox.json")) as handle:
        inbox = json.load(handle)
    if "error" in inbox:
        sys.exit(inbox["error"])
    if inbox["seq"] < after:
        after = 0
    pending = inbox["pending"] if inbox["seq"] > after else []
    if pending or time.time() >= deadline:
        print(json.dumps({{"seq": inbox["seq"], "pending": pending}}))
        sys.exit(0 if pending else 3)
    time.sleep(0.05)
"""

# Stands in for an agent runtime: records how it was started, then does what mode.json says.
FAKE_RUNTIME = f"""#!{sys.executable}
import json, os, subprocess, sys, time
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "mode.json")) as handle:
    mode = json.load(handle)
child = subprocess.Popen(["sleep", "60"]).pid if mode.get("sleep") else None
with open(os.path.join(here, "wakes.log"), "a") as log:
    log.write(json.dumps({{
        "pid": os.getpid(), "child": child, "at": time.time(), "args": sys.argv[1:],
        "stdin": sys.stdin.read(), "env": dict(os.environ)
    }}) + "\\n")
print("SECRET MESSAGE TEXT", flush=True)
print("SECRET MESSAGE TEXT", file=sys.stderr, flush=True)
time.sleep(mode.get("sleep", 0) or mode.get("delay", 0))
sys.exit(mode.get("exit", 0))
"""


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        self.layr0 = self.program("layr0", FAKE_LAYR0)
        self.runtime = self.program("runtime", FAKE_RUNTIME)
        self.state = os.path.join(self.dir, "state", "state.json")
        self.inbox(0)
        self.mode()

    def path(self, name):
        return os.path.join(self.dir, name)

    def program(self, name, source):
        with open(self.path(name), "w") as handle:
            handle.write(source)
        os.chmod(self.path(name), 0o755)
        return self.path(name)

    def write(self, name, content):
        with open(self.path(name) + ".new", "w") as handle:
            json.dump(content, handle)
        os.replace(self.path(name) + ".new", self.path(name))

    def inbox(self, seq, *counts):
        pending = [{"from": f"{EVIL}{i}", "count": n} for i, n in enumerate(counts)]
        self.write("inbox.json", {"seq": seq, "pending": pending})

    def mode(self, **mode):
        self.write("mode.json", mode)

    def records(self, name):
        try:
            with open(self.path(name)) as handle:
                return [json.loads(line) for line in handle if line.endswith("\n")]
        except FileNotFoundError:
            return []

    def peeks(self):
        return self.records("peeks.log")

    def wakes(self):
        return self.records("wakes.log")

    def saved(self):
        with open(self.state) as handle:
            return json.load(handle)

    def wait_for(self, condition, what, timeout=15):
        deadline = time.time() + timeout
        while not condition():
            self.assertLess(time.time(), deadline, f"no {what}")
            time.sleep(0.02)

    def start(self, *options, command=("{notice}",), env=None):
        """`command` holds the runtime's arguments; None leaves the command out."""
        argv = [sys.executable, SCRIPT, "--state-file", self.state, *options]
        if command is not None:
            argv += ["--", self.runtime, *command]
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=self.dir,
            env={
                "PATH": os.environ["PATH"],
                "HOME": self.dir,
                "LAYR0_BIN": self.layr0,
                **(env or {}),
            },
        )
        self.addCleanup(process.communicate)
        self.addCleanup(self.stop, process)
        return process

    def stop(self, process):
        """SIGTERM, not SIGKILL, so the watcher also ends its children."""
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()

    def finish(self, process):
        out, err = process.communicate(timeout=30)
        self.assertEqual(out, "")
        return process.returncode, err

    def run_script(self, *options, **more):
        return self.finish(self.start(*options, **more))


class WakeTest(Case):
    def test_the_command_gets_a_count_and_nothing_from_the_peer(self):
        self.inbox(3, 2, 1)
        code, err = self.run_script("--once", command=("-p", "{notice}", "n={count}"))
        self.assertEqual(code, 0)
        self.assertIn("woke: count=3 exit=0", err)
        (wake,) = self.wakes()
        flag, notice, count = wake["args"]
        self.assertEqual((flag, count, wake["stdin"]), ("-p", "n=3", ""))
        self.assertIn("3 encrypted messages are waiting", notice)
        for words in ("layr0_receive", "layr0 wait --json", "untrusted_peer_data"):
            self.assertIn(words, notice)
        for text in (json.dumps(wake), err, json.dumps(self.saved())):
            self.assertNotIn("Evil", text)

    def test_the_runtime_output_is_not_logged(self):
        self.inbox(1, 1)
        for exit_code in (0, 7):
            self.mode(exit=exit_code)
            _, err = self.run_script("--once", "--cooldown", "0")
            self.assertIn(f"exit={exit_code}", err)
            self.assertNotIn("SECRET", err)
            self.inbox(2, 1)

    def test_nothing_goes_through_a_shell(self):
        self.inbox(1, 1)
        hostile = ("$(touch pwned)", "`touch pwned`", "; touch pwned", "| tee pwned", "*", "a b")
        self.assertEqual(self.run_script("--once", command=hostile)[0], 0)
        self.assertEqual(self.wakes()[0]["args"], list(hostile))
        self.assertFalse(os.path.exists(self.path("pwned")))

    def test_secrets_are_stripped_from_every_child(self):
        self.inbox(1, 1)
        env = {**SECRETS, "LAYR0_STATE_DIR": "/kept"}
        code, err = self.run_script("--once", env=env)
        self.assertEqual(code, 0)
        for record in (*self.peeks(), *self.wakes()):
            self.assertEqual(record["env"]["LAYR0_STATE_DIR"], "/kept")
            self.assertFalse(set(SECRETS) & set(record["env"]))
        self.assertNotIn("sekrit", err)

    def test_mail_that_is_already_known_does_not_wake_again(self):
        self.inbox(1, 1)
        self.start("--cooldown", "0")
        self.wait_for(lambda: len(self.peeks()) == 2, "second peek")
        time.sleep(0.4)
        self.assertEqual(len(self.wakes()), 1)
        self.assertEqual(self.peeks()[1]["args"][3:], ["--after-seq", "1", "--timeout", "300"])
        self.inbox(2, 2)
        self.wait_for(lambda: len(self.wakes()) == 2, "second wake")

    def test_mail_during_the_cooldown_causes_one_wake_when_it_ends(self):
        self.inbox(1, 1)
        self.start("--cooldown", "2", command=("{count}",))
        self.wait_for(lambda: len(self.wakes()) == 1, "first wake")
        first_woke_at = self.saved()["woke_at"]
        for seq in (2, 3, 4):
            self.inbox(seq, seq)
            time.sleep(0.2)
        self.assertEqual(len(self.wakes()), 1)
        self.wait_for(lambda: len(self.wakes()) == 2, "trailing wake")
        time.sleep(2.5)
        _, second = self.wakes()
        # Measure against the watcher's saved cooldown anchor rather than the first runtime's
        # startup timestamp so child spawn jitter under load cannot shrink the observed interval.
        self.assertGreater(second["at"] - first_woke_at, 1.8)
        self.assertEqual(second["args"], ["4"])

    def test_mail_that_was_read_during_the_cooldown_causes_no_wake(self):
        self.inbox(1, 1)
        self.start("--cooldown", "1")
        self.wait_for(lambda: len(self.wakes()) == 1, "first wake")
        self.inbox(2)
        self.wait_for(lambda: len(self.peeks()) == 2, "second peek")
        time.sleep(0.4)
        self.assertEqual(len(self.wakes()), 1)

    def test_the_cooldown_survives_a_restart(self):
        self.inbox(1, 1)
        self.run_script("--once")
        self.inbox(2, 1)
        code, err = self.run_script("--once")
        self.assertEqual(code, 0)
        self.assertIn("cooling down", err)
        self.assertEqual((len(self.peeks()), len(self.wakes())), (1, 1))
        self.assertEqual(self.run_script("--once", "--cooldown", "0")[0], 0)
        self.assertEqual(len(self.wakes()), 2)

    def test_a_failed_wake_is_tried_again_until_the_mail_is_read(self):
        self.inbox(1, 1)
        self.mode(exit=5)
        self.start("--cooldown", "0")
        self.wait_for(lambda: len(self.wakes()) == 2, "retry")
        first, second = self.wakes()
        self.assertGreater(second["at"] - first["at"], 1.8)
        self.inbox(1)
        self.wait_for(lambda: len(self.peeks()) == 3, "third peek", timeout=20)
        time.sleep(0.4)
        self.assertEqual(len(self.wakes()), 2)

    def test_a_slow_failed_wake_still_waits_the_full_retry_backoff(self):
        self.inbox(1, 1)
        self.mode(exit=5, delay=1.2)
        self.start("--cooldown", "0")
        self.wait_for(lambda: len(self.wakes()) == 2, "retry")
        first, second = self.wakes()
        # 1.2s command runtime plus the full 2s MIN_WAKE_RETRY_SECS backoff after failure.
        self.assertGreater(second["at"] - first["at"], 3.0)

    def test_a_command_that_hangs_is_stopped_with_its_children(self):
        self.inbox(1, 1)
        self.mode(sleep=60)
        code, err = self.run_script("--once", "--cmd-timeout", "1")
        self.assertEqual(code, 1)
        self.assertIn("wake failed: count=1 timed out", err)
        (wake,) = self.wakes()
        self.wait_for(lambda: not alive(wake["pid"]), "end of the runtime")
        self.wait_for(lambda: not alive(wake["child"]), "end of its child")


class LifecycleTest(Case):
    def test_one_watcher_per_state_file(self):
        self.start()
        self.wait_for(self.peeks, "peek")
        for options in ((), ("--once",)):
            code, err = self.run_script(*options)
            self.assertEqual(code, 0)
            self.assertIn("another watcher", err)
        self.assertEqual(len(self.peeks()), 1)
        self.start("--state-file", self.path("other.json"))
        self.wait_for(lambda: len(self.peeks()) == 2, "peek of the other watcher")

    def test_a_killed_watcher_leaves_no_lock_behind(self):
        first = self.start()
        self.wait_for(self.peeks, "peek")
        first.kill()
        first.wait()
        # This mail also ends the peek that the killed watcher left behind.
        self.inbox(1, 1)
        self.assertEqual(self.run_script("--once")[0], 0)
        self.assertEqual(len(self.wakes()), 1)

    def test_a_daemon_restart_resets_seq(self):
        self.inbox(9, 1)
        self.run_script("--once", "--cooldown", "0")
        self.assertEqual(self.saved()["seq"], 9)
        self.inbox(1, 1)
        self.assertEqual(self.run_script("--once", "--cooldown", "0")[0], 0)
        self.assertEqual((len(self.wakes()), self.saved()["seq"]), (2, 1))

    def test_a_daemon_restart_with_an_empty_inbox_does_not_hide_later_mail(self):
        self.inbox(9, 1)
        self.run_script("--once", "--cooldown", "0")
        self.inbox(0)
        self.run_script("--once", "--cooldown", "0")
        self.assertEqual((len(self.wakes()), self.saved()["seq"]), (1, 0))
        self.inbox(1, 1)
        self.run_script("--once", "--cooldown", "0")
        self.assertEqual(len(self.wakes()), 2)

    def test_signals_end_the_watcher_and_its_peek(self):
        for number in (signal.SIGTERM, signal.SIGINT):
            before = len(self.peeks())
            watcher = self.start()
            self.wait_for(lambda: len(self.peeks()) > before, "peek")
            watcher.send_signal(number)
            self.assertEqual(self.finish(watcher), (0, ""))
            self.assertFalse(alive(self.peeks()[-1]["pid"]))

    def test_sigterm_during_the_cooldown_ends_the_watcher(self):
        self.inbox(1, 1)
        watcher = self.start("--cooldown", "600")
        self.wait_for(lambda: self.wakes() and self.saved()["seq"] == 1, "wake")
        started = time.time()
        watcher.terminate()
        self.assertEqual(self.finish(watcher)[0], 0)
        self.assertLess(time.time() - started, 5)

    def test_sigterm_during_a_wake_ends_the_runtime_and_keeps_the_mail_new(self):
        self.inbox(1, 1)
        self.mode(sleep=60)
        watcher = self.start()
        self.wait_for(self.wakes, "wake")
        watcher.terminate()
        self.assertEqual(self.finish(watcher)[0], 0)
        (wake,) = self.wakes()
        self.assertFalse(alive(wake["pid"]))
        self.wait_for(lambda: not alive(wake["child"]), "end of the runtime's child")
        self.assertEqual(self.saved()["seq"], 0)

    def test_the_watcher_outlives_a_stopped_daemon(self):
        self.write("inbox.json", {"error": f"layr0: cannot reach layr0 agent {EVIL}"})
        watcher = self.start()
        self.wait_for(lambda: len(self.peeks()) >= 2, "retry")
        self.inbox(1, 1)
        self.wait_for(self.wakes, "wake after the daemon came back")
        watcher.terminate()
        code, err = self.finish(watcher)
        self.assertEqual((code, err.count("layr0 exited with code 1")), (0, 1))
        self.assertNotIn("Evil", err)

    def test_state_is_private_and_a_damaged_file_starts_over(self):
        self.inbox(4, 1)
        self.run_script("--once")
        self.assertEqual(stat.S_IMODE(os.stat(self.state).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.state + ".lock").st_mode), 0o600)
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.state))),
                         ["state.json", "state.json.lock"])
        for damage in ("{", "[]", '{"seq": -1, "woke_at": NaN, "failures": 0}'):
            with open(self.state, "w") as handle:
                handle.write(damage)
            before = len(self.wakes())
            self.assertEqual(self.run_script("--once")[0], 0)
            self.assertEqual(len(self.wakes()), before + 1)


class OnceTest(Case):
    def test_an_empty_inbox_does_nothing(self):
        code, err = self.run_script("--once")
        self.assertEqual(code, 0)
        self.assertIn("no new mail", err)
        self.assertEqual(self.wakes(), [])
        self.assertEqual(self.peeks()[0]["args"][-2:], ["--timeout", "0"])

    def test_failures_exit_1(self):
        self.inbox(1, 1)
        self.mode(exit=9)
        self.assertEqual(self.run_script("--once")[0], 1)
        self.write("inbox.json", {"error": "layr0: down"})
        self.assertEqual(self.run_script("--once", "--cooldown", "0", "--state-file",
                                         self.path("new.json"))[0], 1)


class OptionsTest(Case):
    def refused(self, *options, **more):
        code, err = self.run_script(*options, **more)
        self.assertEqual(code, 2, err)
        self.assertEqual((self.peeks(), self.wakes()), ([], []))
        return err

    def test_bad_options_exit_2(self):
        for options in (
            ("--cooldown", "-1"),
            ("--cooldown", "nan"),
            ("--cooldown", "soon"),
            ("--cmd-timeout", "0"),
            ("--cmd-timeout", "inf"),
            ("--unknown",),
            ("stray",),
        ):
            with self.subTest(options):
                self.refused(*options)

    def test_exactly_one_target(self):
        self.refused(command=None)
        self.refused("--webhook-url", "http://127.0.0.1:1/")

    def test_only_the_fixed_placeholders(self):
        for name in ("from", "sender", "text", "seq"):
            self.assertIn("only {count} and {notice}", self.refused(command=(f"x {{{name}}}",)))
        self.inbox(1, 1)
        kept = ('{"n": 1}', "{}", "{{count}}")
        self.assertEqual(self.run_script("--once", command=kept)[0], 0)
        self.assertEqual(self.wakes()[0]["args"], ['{"n": 1}', "{}", "{1}"])

    def test_missing_programs(self):
        self.assertIn("LAYR0_BIN", self.refused(env={"LAYR0_BIN": "/nonexistent/layr0"}))
        os.remove(self.runtime)
        self.assertIn("cannot find the program", self.refused())

    def test_webhook_urls_that_are_refused(self):
        for url in (
            "",
            "http://example.com/wake",
            "http://192.168.1.5/wake",
            "http://0.0.0.0/wake",
            "http://127.0.0.1.example.com/",
            "http://localhost.example.com/",
            "http://127.0.0.1@example.com/",
            "http://127.0.0.1\\@example.com/",
            "https://user:pw-in-url@example.com/",
            "http://2130706433/",
            "http://127.0.0.1:99999/",
            "http://127.0.0.1/\r\nX-Evil: 1",
            "http://[::1/",
            "https:///wake",
            "https://example.com/#x",
            "ftp://127.0.0.1/",
            "file:///etc/passwd",
            "127.0.0.1:9000",
        ):
            with self.subTest(url):
                self.assertNotIn("pw-in-url", self.refused("--webhook-url", url, command=None))

    def test_a_token_cannot_add_a_header(self):
        env = {"LAYR0_WAKE_WEBHOOK_TOKEN": "sekrit\r\nX-Evil: 1"}
        err = self.refused("--webhook-url", "https://example.com/", command=None, env=env)
        self.assertNotIn("sekrit", err)


class WebhookTest(Case):
    def setUp(self):
        super().setUp()
        self.requests, self.status = [], 200
        case = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                case.requests.append((self.path, dict(self.headers), json.loads(body)))
                self.send_response(case.status)
                self.send_header("Location", "/redirected")
                self.end_headers()

            do_GET = do_POST

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.port = server.server_address[1]

    def post(self, host="127.0.0.1", env=None):
        url = f"http://{host}:{self.port}/hooks/layr0?key=in-url"
        return self.run_script("--once", "--cooldown", "0", "--webhook-url", url,
                               command=None, env=env)

    def test_the_body_is_a_count_and_nothing_from_the_peer(self):
        self.inbox(7, 2, 1)
        # A proxy from the environment must not see a request meant for this machine.
        env = {"LAYR0_WAKE_WEBHOOK_TOKEN": "tok", "http_proxy": "http://127.0.0.1:1"}
        code, err = self.post(env=env)
        self.assertEqual(code, 0, err)
        ((path, headers, body),) = self.requests
        self.assertEqual(path, "/hooks/layr0?key=in-url")
        self.assertEqual(body, {"event": "layr0_mail_waiting", "count": 3, "seq": 7})
        self.assertEqual(headers["Authorization"], "Bearer tok")
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertIn("woke: count=3 http=200", err)
        self.assertNotIn("in-url", err)

    def test_localhost_without_a_token(self):
        self.inbox(1, 1)
        self.assertEqual(self.post(host="localhost")[0], 0)
        self.assertNotIn("Authorization", self.requests[0][1])

    def test_an_error_or_a_redirect_is_a_failed_wake(self):
        self.inbox(1, 1)
        for index, self.status in enumerate((500, 401, 302, 307)):
            if index:
                os.remove(self.state)
            code, err = self.post()
            self.assertEqual((code, len(self.requests)), (1, index + 1))
            self.assertIn(f"http={self.status}", err)
            self.assertEqual(self.saved()["seq"], 0)

    def test_nothing_listening(self):
        self.inbox(1, 1)
        code, err = self.run_script("--once", "--webhook-url", "http://[::1]/", command=None)
        self.assertEqual(code, 1)
        self.assertIn("webhook failed", err)


@unittest.skipUnless(REAL_LAYR0, "no layr0 binary; set LAYR0_TEST_BIN")
class RealLayr0Test(Case):
    def test_wait_has_the_options_the_watcher_uses(self):
        done = subprocess.run([REAL_LAYR0, "wait", "--help"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0)
        for option in ("--peek", "--json", "--after-seq", "--timeout"):
            self.assertIn(option, done.stdout)

    def test_the_real_binary_accepts_the_command_line(self):
        """With no daemon to reach it exits with 1. Rejected options would give 2."""
        env = {"LAYR0_BIN": REAL_LAYR0, "LAYR0_STATE_DIR": self.path("no-daemon")}
        code, err = self.run_script("--once", env=env)
        self.assertEqual(code, 1)
        self.assertIn("layr0 exited with code 1", err)


if __name__ == "__main__":
    unittest.main()
