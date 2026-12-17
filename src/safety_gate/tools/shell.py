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
import selectors
import signal
import stat as stat_mod
import subprocess
import sys
import time
from typing import Any

from ..proposal import ToolProposal
from ..rlimits import child_limits
from . import ToolResult

DEFAULT_TIMEOUT = 30
MAX_OUTPUT_BYTES = 65_536


# Must equal normalize.BINARY_PIN_MAX_BYTES (pinned by test): the authorize-
# time cap is meaningless if exec re-hashes without one — a binary grown
# past it after authorize would force a multi-GB hash per dispatch. Lives
# here rather than imported because tools/ is child-side (import closure):
# normalize is not on the child's path.
EXEC_HASH_MAX_BYTES = 64 * 1024 * 1024


def _hash_fd(fd: int, limit: int = EXEC_HASH_MAX_BYTES) -> str:
    """sha256 of `fd` from the start, refusing past `limit` bytes.

    Without the bound, a binary grown after authorization turns every
    dispatch into a multi-GB streaming hash (G11 review F10): CPU/time
    DoS on a hot path. Raises ValueError past the cap.
    """
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    remaining = limit + 1
    while remaining > 0:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        h.update(chunk)
        remaining -= len(chunk)
    else:
        raise ValueError(
            f"refusing binary: exceeds the {limit}-byte exec-time hash "
            "limit — re-propose to authorize the current bytes")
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

    Stated residual on BOTH platforms (G11 review F9): fd-exec pins the
    inode, not the bytes — a writer to the binary swapping content between
    the exec-time re-hash and the kernel's mapping at execve runs
    unapproved bytes while the audit record attests the approved digest.
    Needs a writable allowlisted binary plus a race win (retryable); the
    sandbox still bounds what the bytes can do. Closing it needs sealed
    memfd execution or fs-verity — future work, not this function.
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
        # argv list + explicit shell=False: the authorized binary (S603).
        proc = subprocess.Popen(  # noqa: S603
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
            # Kernel backstops (address space, file size, process count,
            # CPU) under the userspace timeout and output cap.
            preexec_fn=child_limits(timeout),
        )
    except OSError as exc:
        os.close(bin_fd)
        return ToolResult(ok=False, error=f"cannot execute {argv[0]}: {exc}",
                          summary={"target": proposal.target, "errno": exc.errno})
    os.close(bin_fd)

    stdout, stderr, timed_out, capped = _communicate_bounded(
        proc, timeout, MAX_OUTPUT_BYTES)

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
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        # output_capped means the group was SIGKILLed for flooding past
        # the per-stream cap — unlike the old post-hoc truncation, the
        # prefix here is all the gate ever held, and the binary never
        # finished. Always a failure (see `ok` below).
        "output_capped": capped,
    }

    output = stdout.decode("utf-8", errors="replace")
    error = stderr.decode("utf-8", errors="replace")
    if capped:
        output += f"\n[capped at {MAX_OUTPUT_BYTES} bytes; process killed]"
        error = (f"[output exceeded {MAX_OUTPUT_BYTES} bytes; killed]\n"
                 f"{error}")
    if timed_out:
        error = f"[killed after {timeout}s]\n{error}"

    return ToolResult(
        ok=(proc.returncode == 0 and not timed_out and not capped),
        output=output,
        error=error,
        summary=summary,
    )


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()


def _communicate_bounded(
    proc: subprocess.Popen, timeout: float, cap: int
) -> tuple[bytes, bytes, bool, bool]:
    """Drain stdout/stderr with bounded memory, a deadline, and a cap.

    Returns (stdout, stderr, timed_out, capped). Either stream crossing
    `cap` kills the whole group at once — a flooding binary must not be
    able to trade output volume for memory, and buffering first to find
    out how much was "truncated" later IS the exhaustion. Capped output
    is a failure (the binary never finished), like a timeout: callers
    report it, never silently keep the prefix.

    Memory held: at most ~2 * (cap + one read chunk), regardless of what
    the child writes. stdout and stderr are capped independently — a
    flood on one must not eat the other's budget.
    """
    out: list[bytes] = []
    err: list[bytes] = []
    out_len = err_len = 0
    capped = False
    deadline = time.monotonic() + timeout
    # Invariant: Popen was just given both PIPEs explicitly.
    assert proc.stdout is not None and proc.stderr is not None  # noqa: S101
    for fh in (proc.stdout, proc.stderr):
        os.set_blocking(fh.fileno(), False)

    sel = selectors.DefaultSelector()
    try:
        sel.register(proc.stdout, selectors.EVENT_READ, ("out", out))
        sel.register(proc.stderr, selectors.EVENT_READ, ("err", err))
        live = 2
        while live:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_group(proc)
                proc.wait()
                return (b"".join(out), b"".join(err), True, capped)
            for key, _ in sel.select(min(remaining, 0.1)):
                try:
                    chunk = os.read(key.fd, 65536)
                except OSError:
                    # The fd died mid-drain; treat it as EOF on that
                    # stream (the exit path below reports what happened).
                    chunk = b""
                if not chunk:
                    sel.unregister(key.fileobj)
                    live -= 1
                    continue
                which, buf = key.data
                buf.append(chunk)
                if which == "out":
                    out_len += len(chunk)
                else:
                    err_len += len(chunk)
                if out_len > cap or err_len > cap:
                    capped = True
                    _kill_group(proc)
                    proc.wait()
                    return (b"".join(out)[:cap], b"".join(err)[:cap],
                            False, capped)
    finally:
        sel.close()
    proc.wait()
    return b"".join(out), b"".join(err), False, capped
