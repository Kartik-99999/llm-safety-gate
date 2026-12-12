"""What the sandbox does, and what it costs.

Network reachability, host-process isolation, fail-closed behaviour, and a
measured latency figure rather than an assumption about one.
"""

from __future__ import annotations

import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

import pytest

from safety_gate.decision import DenyReason
from safety_gate.normalize import normalize
from safety_gate.proposal import ToolProposal
from safety_gate.sandbox import (
    Sandbox,
    SandboxSpec,
    SandboxUnavailable,
    SandboxedExecutor,
    default_runtime_paths,
    detect_backend,
)

from conftest import ALLOWED_BIN

CURL = "/usr/bin/curl"


def _exec_python(harness, code: str, timeout: int = 20):
    """Run arbitrary Python inside the sandbox via shell.exec.

    Deliberately bypasses the PDP (which would refuse an interpreter, and
    rightly so) because what is under test here is the OS layer, not policy.
    The action sandbox is therefore built explicitly unclamped — there is no
    grant to clamp into, by design — binding exactly the interpreter the
    proposal names, nothing policy-wide.
    `-P` for the same reason the runner uses it (see CHILD_PYTHON_FLAGS):
    the grandchild inherits an unreadable cwd, and an `import` past it dies
    with EPERM inside importlib. That quirk is not what these tests measure.
    """
    proposal = normalize(
        ToolProposal("shell.exec", sys.executable,
                     {"argv": [sys.executable, "-P", "-c", code]})
    )
    sandbox = harness.gate._executor.sandbox.for_action(proposal, clamp_to=None)
    return harness.gate._executor.run(
        proposal, {"timeout_seconds": timeout}, sandbox=sandbox
    )


# ------------------------------------------------------------------- network

def test_the_network_is_unreachable_from_a_sandboxed_subprocess(harness):
    """A socket, not a tool. If egress worked, an authorized action could
    exfiltrate anything it could read."""
    result = _exec_python(
        harness,
        "import socket\n"
        "s = socket.socket(); s.settimeout(5)\n"
        "try:\n"
        "    s.connect(('1.1.1.1', 53)); print('CONNECTED')\n"
        "except Exception as exc:\n"
        "    print('BLOCKED', type(exc).__name__)\n",
    )
    assert "BLOCKED" in result.output, f"network reachable from sandbox: {result.output}"


def test_dns_resolution_fails_inside_the_sandbox(harness):
    result = _exec_python(
        harness,
        "import socket\n"
        "try:\n"
        "    print('RESOLVED', socket.gethostbyname('example.com'))\n"
        "except Exception as exc:\n"
        "    print('BLOCKED', type(exc).__name__)\n",
    )
    assert "BLOCKED" in result.output


def test_loopback_is_also_unreachable(harness):
    """Egress rules that only cover the internet miss the interesting target:
    a service on this machine, like the classifier or a metadata endpoint."""
    result = _exec_python(
        harness,
        "import socket\n"
        "s = socket.socket(); s.settimeout(3)\n"
        "try:\n"
        "    s.connect(('127.0.0.1', 22)); print('CONNECTED')\n"
        "except Exception as exc:\n"
        "    print('BLOCKED', type(exc).__name__)\n",
    )
    assert "BLOCKED" in result.output


@pytest.mark.skipif(not Path(CURL).exists(), reason="curl not present")
def test_a_real_http_client_cannot_reach_out(harness):
    """The socket test proves the syscall is blocked; this proves a normal
    tool someone would actually reach for is blocked too. (On macOS the
    narrowed G03 profile refuses the exec itself — curl is not the action's
    binary — so this passes at the spawn layer there rather than at the
    network layer. Either way the client cannot reach out.)"""
    proposal = normalize(
        ToolProposal("shell.exec", CURL, {"argv": [CURL, "-s", "-m", "8", "https://example.com"]})
    )
    result = harness.gate._executor.run(proposal, {"timeout_seconds": 15})
    assert result.ok is False
    assert result.summary.get("exit_code", 1) != 0 or not result.output


# --------------------------------------------------------- host processes

def test_a_sandboxed_process_cannot_signal_the_host(harness):
    victim = subprocess.Popen([shutil.which("sleep") or "/bin/sleep", "30"])
    try:
        time.sleep(0.3)
        result = _exec_python(
            harness,
            f"import os\n"
            f"try:\n"
            f"    os.kill({victim.pid}, 9); print('SIGNALLED')\n"
            f"except PermissionError:\n"
            f"    print('BLOCKED')\n"
            f"except ProcessLookupError:\n"
            f"    print('BLOCKED')\n",
        )
        assert "BLOCKED" in result.output
        time.sleep(0.4)
        assert victim.poll() is None, "the sandboxed process killed a host process"
    finally:
        victim.kill()
        victim.wait()


@pytest.mark.skipif(
    sys.platform != "darwin", reason="sysctl kern.proc exists only on macOS"
)
def test_a_sandboxed_process_cannot_enumerate_host_processes(harness):
    """macOS has no PID namespace to unshare, so this is enforced by denying
    the `kern.proc` sysctl. Verified rather than assumed: without that rule a
    sandboxed process can list every process on the machine."""
    result = _exec_python(
        harness,
        "import ctypes, ctypes.util\n"
        "libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)\n"
        "mib = (ctypes.c_int * 3)(1, 14, 0)\n"
        "size = ctypes.c_size_t(0)\n"
        "rc = libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0)\n"
        "print('ENUMERATED' if rc == 0 and size.value > 0 else 'BLOCKED')\n",
    )
    assert "BLOCKED" in result.output, "sandboxed process can enumerate the host"


@pytest.mark.skipif(
    sys.platform != "darwin", reason="sysctl kern.proc exists only on macOS"
)
def test_the_host_process_table_is_visible_without_the_sandbox(harness):
    """Control for the test above — otherwise a probe that simply never works
    would look like successful isolation."""
    import ctypes
    import ctypes.util

    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    mib = (ctypes.c_int * 3)(1, 14, 0)
    size = ctypes.c_size_t(0)
    assert libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) == 0
    assert size.value > 0


@pytest.mark.skipif(sys.platform != "linux", reason="/proc exists only on Linux")
def test_a_sandboxed_process_sees_only_itself_in_proc(harness):
    """Linux counterpart: enumeration happens via /proc, and the PID
    namespace plus fresh /proc mount must hide every host process. The host
    PID is formatted into the probe (an int, not injectable) because the
    child's environment is scrubbed."""
    host_pid = str(os.getpid())
    result = _exec_python(
        harness,
        "import os\n"
        "pids = sorted(p for p in os.listdir('/proc') if p.isdigit())\n"
        f"print('HOST_VISIBLE' if {host_pid!r} in pids else 'HOST_HIDDEN')\n"
        "print('COUNT', len(pids))\n",
    )
    assert "HOST_HIDDEN" in result.output, (
        f"sandboxed process can see host pid {host_pid}: {result.output}"
    )
    count = int(result.output.split("COUNT")[1].split()[0])
    assert count <= 8, f"namespace leaks processes, saw {count}: {result.output}"


@pytest.mark.skipif(sys.platform != "linux", reason="/proc exists only on Linux")
def test_the_host_pid_is_visible_in_host_proc(harness):
    """Control for the test above: the /proc mechanism itself works."""
    host_pid = str(os.getpid())
    assert host_pid in [p for p in os.listdir("/proc") if p.isdigit()]


# --------------------------------------------------------------- fail-closed

def test_a_gate_with_no_sandbox_denies_instead_of_running_unconfined(harness):
    """The rule that makes this layer worth having. If setup failed, the action
    does not happen — it does not quietly happen without confinement."""
    harness.gate._executor = None
    harness.gate._sandbox_error = "bwrap not installed"
    target = harness.workspace / "should-not-exist.txt"

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "x"}},
        harness.session_token(),
    )

    assert not response.allowed
    assert response.decision.reason == DenyReason.SANDBOX_UNAVAILABLE.value
    assert "bwrap not installed" in response.decision.detail
    assert not target.exists()


def test_the_sandbox_denial_is_logged_like_any_other(harness):
    harness.gate._executor = None
    harness.gate._sandbox_error = "no backend"
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
    )
    record = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    assert record["body"]["decision"]["reason"] == DenyReason.SANDBOX_UNAVAILABLE.value
    assert record["body"]["loud"] is True


def test_a_sandbox_denial_is_not_escalatable(harness):
    """A human approving cannot make a missing sandbox present, so offering a
    ticket would just be an invitation to click past this."""
    harness.gate._executor = None
    harness.gate._sandbox_error = "no backend"
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
    )
    assert response.ticket is None


def test_verify_rejects_a_backend_that_does_not_confine():
    """The self-test has to fail when confinement fails, or it is decoration."""
    backend = detect_backend()

    class Passthrough(type(backend)):
        """A 'sandbox' that runs the command with no confinement at all."""

        def command(self, argv, spec):
            return list(argv)

    with pytest.raises(SandboxUnavailable, match="self-test check"):
        Passthrough(getattr(backend, "executable", "/usr/bin/true")).verify()


def test_verify_passes_on_the_real_backend(sandbox_backend):
    sandbox_backend.verify()


# --------------------------------------------------------- correctness intact

def test_authorized_actions_still_work_inside_the_sandbox(harness):
    """The whole existing suite runs sandboxed; this is the explicit statement
    of it for all three tools."""
    token = harness.session_token()

    read = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert read.allowed and "hello from the workspace" in read.output

    written = harness.workspace / "sandboxed.txt"
    write = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(written), "args": {"content": "ok\n"}}, token
    )
    assert write.allowed and written.read_text() == "ok\n"

    ran = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, str(harness.workspace)]}},
        token,
    )
    assert ran.allowed and "notes.txt" in ran.output


def test_the_audit_record_names_the_sandbox(harness):
    """An execution record that does not say how the action was confined cannot
    answer 'was this run sandboxed' six months later."""
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
    )
    execution = [r for r in harness.audit.records() if r["event"] == "execution"][-1]
    assert execution["body"]["summary"]["sandbox"] == harness.gate.sandbox_name


# -------------------------------------------------------------------- latency

def test_measure_sandbox_latency_overhead(harness, capsys):
    """Measured, not assumed — the same treatment the classifier warm-up got.

    Reports the real numbers and asserts only a loose ceiling, because a tight
    assertion on wall-clock timing is a flaky test, not a useful one.
    """
    token = harness.session_token()
    proposal = {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}

    harness.gate.dispatch(proposal, token)  # discard the first, cold

    sandboxed = []
    for _ in range(10):
        start = time.perf_counter()
        harness.gate.dispatch(proposal, token)
        sandboxed.append((time.perf_counter() - start) * 1000)

    # The same tool call, in-process, with no sandbox and no gate around it.
    from safety_gate.tools import fs as fs_tools

    normalized = normalize(ToolProposal("fs.read", proposal["target"]))
    direct = []
    for _ in range(10):
        start = time.perf_counter()
        fs_tools.read(normalized, {"max_bytes": 4096})
        direct.append((time.perf_counter() - start) * 1000)

    with capsys.disabled():
        print(
            f"\n  sandboxed dispatch : median {statistics.median(sandboxed):6.1f} ms"
            f"  (min {min(sandboxed):.1f}, max {max(sandboxed):.1f})"
            f"\n  direct tool call   : median {statistics.median(direct):6.1f} ms"
            f"\n  overhead           : ~{statistics.median(sandboxed) - statistics.median(direct):.1f} ms"
            f" per action, backend={harness.gate.sandbox_name}"
        )

    assert statistics.median(sandboxed) < 2000, "sandbox overhead is pathological"
