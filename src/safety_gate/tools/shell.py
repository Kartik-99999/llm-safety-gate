"""Subprocess execution.

Three things matter here, and all three are about making the allowlist mean
what it appears to mean:

1. **No shell.** `shell=False`, always. The moment a command goes through
   `sh -c`, the allowlisted binary is `/bin/sh` and everything after it is
   free-form — quoting, pipes, `;`, backticks. An allowlist over a shell
   string is decoration.

2. **argv, not a command string.** The model proposes a list. There is no
   parsing step in which quoting can be gotten wrong.

3. **A scrubbed environment.** The child gets a small, fixed env rather than
   the gate's. Inheriting it would hand over `LD_PRELOAD` / `DYLD_INSERT_
   LIBRARIES`, `PATH`, `PYTHONPATH` and friends — all of which turn an
   allowlisted binary into an arbitrary one without ever changing argv.

This is not a sandbox and does not claim to be. An allowlisted binary still
runs with the gate's uid and can do whatever that uid can. Confinement is the
P1 item (bubblewrap/seccomp, or a microVM for generated code); the honest
scope of this file is "only the permitted binary runs, with the permitted
arguments, for a bounded time".
"""

from __future__ import annotations

import hashlib
import os
import signal
import subprocess
from typing import Any

from ..proposal import ToolProposal
from . import ToolResult

DEFAULT_TIMEOUT = 30
MAX_OUTPUT_BYTES = 65_536

# Deliberately minimal. Nothing is inherited from the gate process.
BASE_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
}


def exec_(proposal: ToolProposal, obligations: dict[str, int]) -> ToolResult:
    argv: list[str] = list(proposal.args["argv"])
    cwd: str | None = proposal.args.get("cwd")
    timeout = int(obligations.get("timeout_seconds", DEFAULT_TIMEOUT))

    try:
        proc = subprocess.Popen(
            argv,
            shell=False,
            cwd=cwd,
            env=dict(BASE_ENV),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # Own process group, so a timeout can take the children too. A
            # process that spawns and returns would otherwise leave work
            # running after the gate believed the action was over.
            start_new_session=True,
        )
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot execute {argv[0]}: {exc}",
                          summary={"target": proposal.target, "errno": exc.errno})

    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(proc)
        stdout, stderr = proc.communicate()

    stdout_b, stdout_trunc = _cap(stdout)
    stderr_b, stderr_trunc = _cap(stderr)

    summary: dict[str, Any] = {
        "target": proposal.target,
        "argv": argv,
        "cwd": cwd,
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "timeout_seconds": timeout,
        "stdout_bytes": len(stdout or b""),
        "stderr_bytes": len(stderr or b""),
        "stdout_sha256": hashlib.sha256(stdout or b"").hexdigest(),
    }

    output = stdout_b.decode("utf-8", errors="replace")
    if stdout_trunc:
        output += f"\n[truncated at {MAX_OUTPUT_BYTES} bytes]"

    error = stderr_b.decode("utf-8", errors="replace")
    if stderr_trunc:
        error += f"\n[truncated at {MAX_OUTPUT_BYTES} bytes]"
    if timed_out:
        error = f"[killed after {timeout}s]\n{error}"

    return ToolResult(
        ok=(proc.returncode == 0 and not timed_out),
        output=output,
        error=error,
        summary=summary,
    )


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()


def _cap(raw: bytes | None) -> tuple[bytes, bool]:
    raw = raw or b""
    if len(raw) <= MAX_OUTPUT_BYTES:
        return raw, False
    return raw[:MAX_OUTPUT_BYTES], True
