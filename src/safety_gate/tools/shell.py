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
import stat as stat_mod
import subprocess
import sys
from typing import Any

from ..proposal import ToolProposal
from . import ToolResult

DEFAULT_TIMEOUT = 30
MAX_OUTPUT_BYTES = 65_536


def _hash_fd(fd: int) -> str:
    """sha256 of everything readable from `fd`, from the start."""
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def _verified_binary(target: str, expected: str | None) -> tuple[int, str, str]:
    """Open `target` and prove it is the authorized bytes.

    Returns (fd, actual_digest, exec_path): an open fd on the verified
    regular file, the digest just sampled from it, and the path the child
    should execute. Raises OSError/ValueError on anything else — the caller
    turns those into a refusal, never an execution.

    On Linux the exec path is /proc/self/fd/N, so the bytes hashed here are
    the bytes the kernel executes: no name left to race on between the
    re-hash and the exec. macOS has no fd-exec without giving up per-binary
    exec gating, so it re-executes the verified path; the residual is a
    microsecond window between the re-hash and the exec, stated plainly in
    the summary's exec_method.
    """
    if expected is None:
        raise ValueError(
            f"refusing {target}: no authorize-time digest — only proposals "
            "normalized by this gate (which pins the binary bytes) may be "
            "executed")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode):
            raise ValueError(f"refusing {target}: not a regular file")
        actual = _hash_fd(fd)
        if actual != expected:
            raise ValueError(
                f"refusing {target}: binary changed since authorization "
                f"(authorized {expected[:16]}…, now {actual[:16]}…) — "
                "re-propose to authorize the current bytes")
    except BaseException:
        os.close(fd)
        raise
    if sys.platform == "linux":
        return fd, actual, f"/proc/self/fd/{fd}"
    return fd, actual, target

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
        bin_fd, bin_digest, exec_path = _verified_binary(
            proposal.target, proposal.exec_digest)
    except (OSError, ValueError) as exc:
        return ToolResult(ok=False, error=str(exc),
                          summary={"target": proposal.target})

    try:
        proc = subprocess.Popen(
            # argv[0] stays the real path even on Linux, where the image
            # comes from the fd: a process that reads argv[0] to decide what
            # to be (busybox-style multi-call binaries) must see the name it
            # was authorized under, not /proc/self/fd/N.
            argv,
            executable=exec_path,
            shell=False,
            cwd=cwd,
            env=dict(BASE_ENV),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # On Linux the executed image IS this fd, so it must survive
            # into the child. (Empty elsewhere: pass_fds=[] is a no-op.)
            pass_fds=(bin_fd,) if sys.platform == "linux" else (),
            # Own process group, so a timeout can take the children too. A
            # process that spawns and returns would otherwise leave work
            # running after the gate believed the action was over.
            start_new_session=True,
        )
    except OSError as exc:
        os.close(bin_fd)
        return ToolResult(ok=False, error=f"cannot execute {argv[0]}: {exc}",
                          summary={"target": proposal.target, "errno": exc.errno})
    os.close(bin_fd)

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
        # Which bytes ran, and how the gate knows: the digest re-sampled
        # from the executed file just before exec, and whether the kernel
        # executed the verified fd itself (Linux) or the re-verified path
        # (macOS, which has no fd-exec under per-binary exec gating).
        "binary_sha256": bin_digest,
        "exec_method": ("verified-fd" if sys.platform == "linux"
                        else "verified-path"),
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
