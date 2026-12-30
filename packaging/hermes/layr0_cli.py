"""Runs the local ``layr0`` program and checks its JSON answers.

No key, signature or socket is handled here: ``layr0`` talks to the custody daemon. Standard library only, so the
tests run without Hermes.
"""

import json
import os
import re
import subprocess

# The message goes to `layr0 send` as one argument, and Linux limits a single argument to 128 KiB.
MAX_MESSAGE_BYTES = 64 * 1024
MAX_WAIT_SECONDS = 60
COMMAND_TIMEOUT = 60
MAX_ERROR_CHARS = 2000

MISSING = (
    "The `layr0` program was not found on PATH. Install it from https://layr0.dev, run `layr0 init`, "
    "then start `layr0 agent`."
)
START_DAEMON = "The layr0 custody daemon is not running. Start it with `layr0 agent`, then try again."

# Control and text-direction characters that a terminal could act on; tab and newline stay.
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


class Layr0Error(Exception):
    """An expected failure, worded for the model and the person."""


def status() -> dict:
    return _pick(
        _running_status(),
        "running", "did", "custody", "wire_versions", "peer_mode", "peer_count",
        "relay_url", "relay_transport", "pending_approvals", "owner_notices",
    )


def send(peer: str, message: str, sealed: bool = False) -> dict:
    if not message:
        raise Layr0Error("The message is empty.")
    if len(message.encode("utf-8", "surrogatepass")) > MAX_MESSAGE_BYTES:
        raise Layr0Error(f"The message is over {MAX_MESSAGE_BYTES} bytes. Send it in parts.")
    flags = ["--sealed"] if sealed else []
    return _run_json(["send", *flags, "--json", "--", _named("peer", peer), message])


def receive(sender: str = "", wait_seconds: int = 5) -> dict:
    """Takes one message off the queue. Its text stays inside the ``untrusted_peer_data`` envelope."""
    wait = _whole("wait_seconds", wait_seconds, MAX_WAIT_SECONDS)
    result = _run(["wait", "--json", f"--timeout={wait}", *_option("--from", sender)], timeout=wait + 15)
    if result.returncode == 3:  # `layr0 wait` exits 3 when no message came in time.
        return {"received": False, "waited_seconds": wait}
    answer = _parsed(result, "wait")
    _require_envelope(answer.get("message"), "message")
    return {**answer, "received": True}


def peers() -> dict:
    answer = _run_json(["peer", "list", "--json"])
    _require_daemon(answer)
    return _pick(answer, "running", "peer_mode", "live_peer_mode", "peers", "drift", "owner_notices")


def search(query: str, capability: str = "", limit: int = 10, cursor: str = "") -> dict:
    args = [
        "search", "--json", f"--limit={_whole('limit', limit, 50)}",
        *_option("--capability", capability), *_option("--cursor", cursor),
        "--", _named("query", query),
    ]
    # Without the daemon, `layr0 search` asks the public feed instead of failing, so ask for the daemon first.
    _running_status()
    answer = _run_json(args)
    if answer.get("request_signed") is not True:
        raise Layr0Error(START_DAEMON)
    _require_envelope(answer.get("results"), "search results")
    return answer


def _running_status() -> dict:
    """The status of the daemon that sends and receives. Fails when it is not running."""
    # `layr0 send` and `layr0 wait` follow LAYR0_AGENT_SOCKET. `layr0 status` prefers the default operator socket,
    # which can belong to another identity, unless it is told which socket to use.
    socket = _option("--socket", os.environ.get("LAYR0_AGENT_SOCKET", ""))
    answer = _run_json(["status", "--json", *socket])
    _require_daemon(answer)
    return answer


def _run(args: list[str], timeout: float = COMMAND_TIMEOUT) -> subprocess.CompletedProcess:
    if any("\0" in arg for arg in args):
        raise Layr0Error("An argument contains a NUL character.")
    try:
        return subprocess.run(
            ["layr0", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
            encoding="utf-8", errors="replace", check=False,
        )
    except FileNotFoundError:
        raise Layr0Error(MISSING) from None
    except subprocess.TimeoutExpired:
        raise Layr0Error(f"`layr0 {args[0]}` was stopped before it finished.") from None
    except (OSError, UnicodeError) as error:
        raise Layr0Error(f"`layr0 {args[0]}` did not start: {type(error).__name__}.") from None


def _run_json(args: list[str]) -> dict:
    return _parsed(_run(args), args[0])


def _parsed(result: subprocess.CompletedProcess, command: str) -> dict:
    if result.returncode == 2 and "unrecognized subcommand" in result.stderr:
        raise Layr0Error(f"This layr0 has no `{command}` command. Update it with `layr0 upgrade`.")
    if result.returncode != 0:
        why = _CONTROL.sub("", result.stderr).strip()[:MAX_ERROR_CHARS]
        raise Layr0Error(why or f"`layr0 {command}` failed with exit code {result.returncode}.")
    try:
        answer = json.loads(result.stdout)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        # The output is not shown: it could hold a peer's text without its envelope.
        raise Layr0Error(f"`layr0 {command}` did not answer with a JSON object.")
    return answer


def _require_daemon(answer: dict) -> None:
    if answer.get("running") is not True:
        raise Layr0Error(START_DAEMON)


def _require_envelope(value: object, what: str) -> None:
    if not isinstance(value, dict) or value.get("provenance") != "untrusted_peer_data" or "data" not in value:
        raise Layr0Error(f"layr0 returned {what} without the untrusted_peer_data label. The content is withheld.")


def _pick(answer: dict, *keys: str) -> dict:
    return {key: answer[key] for key in keys if key in answer}


def _option(name: str, value: str) -> list[str]:
    """``--name=value`` as one argument, so a value that starts with a dash stays a value."""
    return [f"{name}={value}"] if value else []


def _named(what: str, value: str) -> str:
    if not value.strip():
        raise Layr0Error(f"The {what} is empty.")
    return value


def _whole(what: str, value: int, most: int) -> int:
    if type(value) is not int or not 1 <= value <= most:
        raise Layr0Error(f"{what} must be a whole number from 1 to {most}.")
    return value
