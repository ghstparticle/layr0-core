#!/usr/bin/env python3
"""Start `layr0 agent` from state that lives under /workspace.

For hosted sandboxes that keep only /workspace between runs. Safe to run at the start of
every scheduled run: it does nothing when the daemon already answers. Python 3.9+, standard
library only. Setup guide: docs/adapters/hark.md

Inspired by Matt Van Horn's Hark adapter in https://github.com/mvanhorn/agent-tincan

Environment:
  LAYR0_STATE_DIR            state directory (default /workspace/.layr0)
  LAYR0_RELAY_URL            relay origin (default https://relay.layr0.dev)
  LAYR0_BIN                  layr0 binary (default: `layr0` on PATH)
  LAYR0_ACCEPT_WEAK_CUSTODY  set to 1 to pass --accept-weak-custody, which a sandbox that
                             runs everything as one user needs

Exit codes: 0 running, 1 failed to start, 2 bad configuration, 3 no identity.
"""

import fcntl
import json
import os
import shutil
import stat
import subprocess
import sys
import time

DEFAULT_STATE_DIR = "/workspace/.layr0"
DEFAULT_RELAY_URL = "https://relay.layr0.dev"
START_TIMEOUT_SECS = 30
MAX_LOG_BYTES = 1024 * 1024

# These would point the CLI at another daemon, another state directory or a raw key.
CONFLICTING_ENV = (
    "LAYR0_AGENT_SOCKET",
    "LAYR0_OPERATOR_SOCKET",
    "LAYR0_CONFIG_DIR",
    "LAYR0_SIGNING_KEY",
    "PROOFNET_SIGNING_KEY",
)


class AdapterError(Exception):
    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def note(message):
    print(f"layr0: {message}", file=sys.stderr)


def state_dir():
    path = os.environ.get("LAYR0_STATE_DIR") or DEFAULT_STATE_DIR
    if not os.path.isabs(path):
        raise AdapterError("LAYR0_STATE_DIR must be an absolute path", 2)
    return path


def layr0_bin():
    path = os.environ.get("LAYR0_BIN") or shutil.which("layr0")
    if not path or not os.access(path, os.X_OK):
        raise AdapterError("layr0 binary not found; set LAYR0_BIN or PATH", 2)
    return path


def child_env(state):
    env = {k: v for k, v in os.environ.items() if k not in CONFLICTING_ENV}
    env["LAYR0_STATE_DIR"] = state
    return env


def secure_state(state):
    """Restore owner-only modes, which a volume snapshot can lose. Never creates state."""
    try:
        info = os.lstat(state)
    except FileNotFoundError:
        raise AdapterError(f"{state} does not exist; run `layr0 init` once (see hark.md)", 3)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise AdapterError(f"{state} must be a real directory owned by this user", 2)
    # A new identity would mean a new DID, so a missing one is an error, not a cue to init.
    if not os.path.isfile(os.path.join(state, "identity.cbor")):
        raise AdapterError(f"no identity in {state}; restore it or run `layr0 init`", 3)

    restrict(state, 0o700)
    for name in ("keys.cbor", "identity.key"):
        path = os.path.join(state, name)
        if os.path.lexists(path):
            if not stat.S_ISREG(os.lstat(path).st_mode):
                raise AdapterError(f"{path} must be a regular file", 2)
            restrict(path, 0o600)


def restrict(path, mode):
    current = stat.S_IMODE(os.stat(path).st_mode)
    if current == mode:
        return
    if current & 0o077:
        note(f"{path} was mode {current:04o}; other users may have read it")
    os.chmod(path, mode)
    if stat.S_IMODE(os.stat(path).st_mode) != mode:
        raise AdapterError(f"{path}: this filesystem does not keep mode {mode:04o}", 2)


def open_private(path, flags):
    return os.open(path, flags | os.O_CREAT | os.O_NOFOLLOW, 0o600)


def open_log(state, name):
    fd = open_private(os.path.join(state, name), os.O_WRONLY | os.O_APPEND)
    if os.fstat(fd).st_size > MAX_LOG_BYTES:
        os.ftruncate(fd, 0)
    return fd


def daemon_status(binary, state):
    """The daemon's status, or None when no daemon answers on the socket."""
    try:
        result = subprocess.run(
            [binary, "status", "--state-dir", state, "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            env=child_env(state),
        )
        status = json.loads(result.stdout)
    except (subprocess.TimeoutExpired, ValueError):
        return None
    return status if isinstance(status, dict) and status.get("running") is True else None


def ensure_running():
    """Return (binary, state) once a daemon is running, starting it if needed."""
    state = state_dir()
    binary = layr0_bin()
    secure_state(state)
    status = daemon_status(binary, state)
    if status is None:
        status = start_locked(binary, state)
    wanted = os.environ.get("LAYR0_RELAY_URL") or DEFAULT_RELAY_URL
    if (status.get("relay_url") or "").rstrip("/") != wanted.rstrip("/"):
        note(f"the running daemon is not using {wanted}; stop it and run this again")
    return binary, state


def start_locked(binary, state):
    # The kernel drops this lock when its holder exits, so it cannot go stale. It is never
    # unlinked, and neither are the daemon's own `lock` and `agent.sock`: the daemon replaces
    # a leftover socket itself, after it holds `lock`.
    deadline = time.monotonic() + START_TIMEOUT_SECS
    fd = open_private(os.path.join(state, "start.lock"), os.O_RDWR)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise AdapterError("another start is still in progress")
                time.sleep(0.1)
        # Another run may have started the daemon while this one waited.
        return daemon_status(binary, state) or start_daemon(binary, state)
    finally:
        os.close(fd)


def start_daemon(binary, state):
    argv = [binary, "agent", "--state-dir", state]
    argv += ["--relay-url", os.environ.get("LAYR0_RELAY_URL") or DEFAULT_RELAY_URL]
    if os.environ.get("LAYR0_ACCEPT_WEAK_CUSTODY") == "1":
        argv.append("--accept-weak-custody")

    log = open_log(state, "agent.log")
    try:
        daemon = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            env=child_env(state),
            start_new_session=True,  # outlive the shell that ran this script
        )
    finally:
        os.close(log)

    deadline = time.monotonic() + START_TIMEOUT_SECS
    while time.monotonic() < deadline and daemon.poll() is None:
        status = daemon_status(binary, state)
        if status is not None:
            note(f"agent started as {status.get('did')}")
            return status
        time.sleep(0.1)
    if daemon.poll() is None:
        daemon.terminate()
    raise AdapterError(f"agent did not start; see {os.path.join(state, 'agent.log')}")


def run(main):
    """Run `main`, turning an expected failure into one stderr line and an exit code."""
    os.umask(0o077)
    try:
        main()
    except AdapterError as error:
        note(error)
        sys.exit(error.code)
    except OSError as error:
        note(f"{type(error).__name__}: {error}")
        sys.exit(1)


if __name__ == "__main__":
    run(ensure_running)
