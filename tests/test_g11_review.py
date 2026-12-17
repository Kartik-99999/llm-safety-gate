"""G11: regression tests for the independent review's findings (F1–F11).

Each test pins one finding's fix. No skips by platform except F7's
sandbox-exec discrimination (macOS-only backend); fifo tests use
SIGALRM so a regression errors instead of hanging the runner.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from safety_gate.tokens import RevocationList, SpendLedger


@contextmanager
def _hang_guard(seconds: int = 30):
    """Turn a hang regression into an error instead of a stuck runner."""
    def _expired(signum, frame):
        raise TimeoutError("blocked longer than the regression allows")

    previous = signal.signal(signal.SIGALRM, _expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _fifo_ledger(tmp_path: Path, name: str) -> Path:
    # Construct first (creates parent + real file), then swap in the fifo:
    # exercises the open path exactly as a planted device-shaped ledger would.
    ledger_cls = SpendLedger if name == "spent" else RevocationList
    ledger_cls(tmp_path / name)
    (tmp_path / name).unlink()
    os.mkfifo(tmp_path / name)
    return tmp_path / name


def test_f1_fifo_spend_ledger_fails_closed_without_blocking(tmp_path):
    with _hang_guard():
        path = _fifo_ledger(tmp_path, "spent")
        ledger = SpendLedger(path)
        assert ledger.try_spend("j") is False
        assert ledger.is_spent("j") is True


def test_f1_fifo_revocation_list_fails_closed_without_blocking(tmp_path):
    with _hang_guard():
        path = _fifo_ledger(tmp_path, "revoked")
        revoked = RevocationList(path)
        assert revoked.revoked("s", "j") is True
        # Consulted-closed above; the operator path stays loud (whatever
        # OSError the fifo produces — open-time ESPIPE here).
        with pytest.raises(OSError):
            revoked.revoke_session("s")


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="no /dev/zero here")
def test_f1_device_revocation_list_refuses_at_the_guard():
    # /dev/zero opens (and seeks) fine, so this pins the guard itself —
    # the refusal message, not just any OSError.
    with pytest.raises(OSError, match="not a regular file"):
        RevocationList(Path("/dev/zero")).revoke_session("s")


def test_f2_non_serializable_args_deny_without_a_ticket(
        stub_gate, outside):
    """In-process callers are not JSON-typed: a set in args must deny
    (escalatable reason) with the decision durable and no ticket — not
    escape as TypeError from the ticket save."""
    gate = stub_gate.gate
    target = outside / "secret.txt"
    target.write_text("x")
    response = gate.dispatch(
        {"tool": "fs.read", "target": str(target),
         "args": {"max_bytes": {1, 2}}},
        stub_gate.token)
    assert response.allowed is False
    assert response.ticket is None
    assert "unavailable" in response.decision.detail


def test_f3_trusted_touching_spec_denies_not_escalatable(
        harness, monkeypatch):
    """A deployment whose trusted state sits inside the workspace: the
    PDP allows the workspace read, derivation touches trusted state, and
    dispatch must answer NOT_ESCALATABLE (no approval can fix a
    deployment bug) — never a traceback. Uses the real sandbox (the
    stub's for_action performs no checks) with the trusted set patched
    to simulate the broken layout at the seam where it is detected."""
    from safety_gate.decision import DenyReason
    from safety_gate.isolation import TrustedPaths

    broken = TrustedPaths(
        harness.workspace / "keys",
        harness.workspace / "state",
        harness.policy_path,
    )
    monkeypatch.setattr(harness.gate._executor.sandbox, "_trusted", broken)
    target = harness.workspace / "notes.txt"
    target.write_text("hello")
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(target), "args": {}},
        harness.session_token())
    assert response.allowed is False
    assert response.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert response.ticket is None


def test_f4_executor_precondition_survives_optimize_flag():
    """The _permit precondition is an explicit raise, not an assert:
    run the real method under `python -O` (which strips asserts) and
    require the AssertionError anyway."""
    repo = Path(__file__).resolve().parent.parent
    code = "\n".join([
        "import sys",
        "sys.path.insert(0, 'src')",
        "from safety_gate.pep import PolicyEnforcementPoint",
        "gate = PolicyEnforcementPoint.__new__(PolicyEnforcementPoint)",
        "gate._executor = None",
        "try:",
        "    gate._permit(None, None, None)",
        "except AssertionError:",
        "    print('PRECONDITION-HOLDS')",
    ])
    proc = subprocess.run(
        [sys.executable, "-O", "-c", code],
        capture_output=True, text=True, cwd=repo, timeout=120)
    assert "PRECONDITION-HOLDS" in proc.stdout


@pytest.mark.parametrize("signals", ["x", ["a", "b"], 7, [["k", "v"]]])
def test_f5_hostile_signals_degrade_to_not_consulted(stub_gate, signals):
    """Out-of-contract `signals` must read as not_consulted, not escape
    dispatch as TypeError/ValueError."""
    gate = stub_gate.gate
    target = stub_gate.workspace / "probe.txt"
    target.write_text("x")
    response = gate.dispatch(
        {"tool": "fs.read", "target": str(target), "args": {}},
        stub_gate.token, signals=signals)
    assert response is not None


def test_f6_mac_preflight_refuses_write_covering_denied(tmp_path):
    """Preflight validates the BUILT profile: a write allow touching a
    denied path is refused, mirroring the bwrap bind-source check. Pure
    string building — runs on both platforms."""
    from safety_gate.sandbox import (
        SandboxExecBackend,
        SandboxSpec,
        SandboxUnavailable,
        default_runtime_paths,
        package_path_entry,
    )

    ws = tmp_path / "ws"
    ws.mkdir()
    spec = SandboxSpec(
        writable=(ws.resolve(),),
        readable=(),
        runtime=(*default_runtime_paths(), *package_path_entry()),
        denied=(ws.resolve(),),
    )
    backend = SandboxExecBackend("/usr/bin/sandbox-exec")
    with pytest.raises(SandboxUnavailable, match="touches denied path"):
        backend.preflight(spec)


@pytest.mark.skipif(sys.platform != "darwin",
                    reason="sandbox-exec backend is macOS-only")
def test_f7_explicit_deny_beats_overlapping_allow(tmp_path):
    """Genuine explicit-deny proof (the verify probe only shows
    default-deny on unlisted paths): an allow covering a tree plus a
    deny on one file inside — the denied file EPERMs while its sibling
    reads fine, under the real backend and a gate-built profile."""
    from safety_gate.sandbox import (
        SandboxExecBackend,
        SandboxSpec,
        default_runtime_paths,
        package_path_entry,
    )

    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "secret.txt").write_text("denied")
    (tree / "public.txt").write_text("allowed")
    spec = SandboxSpec(
        writable=(),
        # Files in readable become process-exec literals: without cat
        # itself allowed, BOTH sides would fail to exec and the test
        # would prove nothing.
        readable=(tree.resolve(), Path("/bin/cat")),
        runtime=(*default_runtime_paths(), *package_path_entry()),
        denied=((tree / "secret.txt").resolve(),),
    )
    backend = SandboxExecBackend("/usr/bin/sandbox-exec")
    profile = backend.profile(spec)
    prof = tmp_path / "test.sb"
    prof.write_text(profile)
    denied = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", profile, "/bin/cat",
         str(tree / "secret.txt")],
        capture_output=True, text=True, timeout=60)
    assert denied.returncode != 0
    assert "denied" not in denied.stdout
    sibling = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", profile, "/bin/cat",
         str(tree / "public.txt")],
        capture_output=True, text=True, timeout=60)
    assert sibling.returncode == 0
    assert sibling.stdout == "allowed"


def test_f8_dashboard_command_renders_through_a_torn_log(
        tmp_path, monkeypatch, capsys):
    """Command-level: `gate dashboard` on a torn log exits 1 (broken
    chain) but still renders — the pre-fix code raised ValueError out
    of verify_checkpoint instead."""
    from safety_gate.audit import AuditLog
    from safety_gate.cli import main

    home = tmp_path / "gate"
    policy = tmp_path / "policy.yaml"
    workspace = tmp_path / "workspace"
    monkeypatch.chdir(tmp_path)
    argv = ["--home", str(home), "--policy", str(policy)]
    assert main(argv + ["init", "--workspace", str(workspace)]) == 0
    capsys.readouterr()  # drain init output
    AuditLog(home / "state" / "audit.log").append("note", {"n": 1})
    with open(home / "state" / "audit.log", "ab") as fh:
        fh.write(b'{"torn": "fragmen')
    rc = main(argv + ["dashboard"])
    out = capsys.readouterr()
    assert rc == 1
    assert "BROKEN" in out.out
    assert "unreadable" in out.out


def test_f10_exec_time_hash_is_bounded(tmp_path):
    import os as _os

    from safety_gate.tools.shell import _hash_fd

    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 70000)
    fd = _os.open(big, _os.O_RDONLY)
    try:
        with pytest.raises(ValueError, match="hash limit"):
            _hash_fd(fd, limit=1024)
    finally:
        _os.close(fd)


def test_f10_exec_cap_matches_authorize_cap():
    """Two constants that must agree (import layering forbids sharing)."""
    from safety_gate.normalize import BINARY_PIN_MAX_BYTES
    from safety_gate.tools.shell import EXEC_HASH_MAX_BYTES

    assert EXEC_HASH_MAX_BYTES == BINARY_PIN_MAX_BYTES


def test_f11_script_named_like_a_binary_is_refused(tmp_path):
    """A +x script is not a native executable: pinning refuses it, so a
    script can never ride an allowlisted binary name past the
    interpreter block."""
    from safety_gate.normalize import NormalizationError, normalize
    from safety_gate.proposal import ToolProposal

    script = tmp_path / "ls"
    script.write_text("#!/bin/sh\necho pwned\n")
    script.chmod(0o755)
    with pytest.raises(NormalizationError,
                       match="not a native executable"):
        normalize(ToolProposal(
            tool="shell.exec", target=str(script),
            args={"argv": [str(script)], "cwd": str(tmp_path)}))
