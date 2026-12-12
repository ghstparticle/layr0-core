"""Console script shim for `uvx layr0` (KTD11).

Execs the native `layr0` binary installed by the companion `layr0-cli` wheel
(or on PATH) so `uvx layr0 ...` runs the single static Rust binary with zero npm.
"""

from __future__ import annotations

import os
import shutil
import sys
import sysconfig
from pathlib import Path


def _find_layr0_binary() -> str | None:
    self_path = Path(sys.argv[0]).resolve() if sys.argv else None
    scripts_dir = Path(sysconfig.get_path("scripts"))
    exe_name = "layr0.exe" if os.name == "nt" else "layr0"

    candidates = [
        scripts_dir / exe_name,
        Path(sys.prefix) / "bin" / exe_name,
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            if self_path is None or candidate.resolve() != self_path:
                return str(candidate)

    # Search PATH while avoiding recursively execing this Python wrapper script.
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        found = shutil.which(exe_name, path=entry)
        if found and (self_path is None or Path(found).resolve() != self_path):
            return found
    return None


def main() -> None:
    binary = _find_layr0_binary()
    if binary is None:
        sys.stderr.write(
            "layr0: native `layr0` binary not found. Install `layr0-cli` "
            "or run `curl -fsSL https://layr0.dev/install.sh | sh`.\n"
        )
        raise SystemExit(127)
    os.execv(binary, [binary, *sys.argv[1:]])


if __name__ == "__main__":
    main()
