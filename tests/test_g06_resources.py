"""G06: resource containment.

B1 — streaming capture: flooding stdout/stderr kills the group at the
cap (no unbounded buffering); normal exits and timeouts keep their
shape; children are reaped, never leaked.
B2 — effective ceiling: a 1GB policy cap clamps to 16 MiB in decisions
and obligations; oversized reads truncate there.
B3 — session budgets: atomic check-and-reserve on actions + write bytes,
denials included; traversal-safe ledger names; corrupt records reset;
idle pruning.
B4 — rlimits: the preexec factory applies FSIZE/NPROC/CPU on both
platforms (AS Linux-only) — proven by a child echoing its own limits.
B5 — small bounds: token-file cap, dashboard deque.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import SHELL_BIN

from safety_gate.budgets import SessionBudget
from safety_gate.decision import DenyReason
from safety_gate.normalize import normalize
from safety_gate.pdp import EFFECTIVE_MAX_BYTES, evaluate
from safety_gate.policy import (
    Policy,
    PolicyError,
    Rule,
    TargetMatcher,
    load_policy,
)
from safety_gate.proposal import ToolProposal
from safety_gate.rlimits import child_limits
from safety_gate.tokens import SESSION, Grant, ScopeEntry

YES_BIN = str(Path("/usr/bin/yes").resolve())
SH_BIN = str(Path("/bin/sh").resolve())


def _grant(scopes) -> Grant:
    return Grant(typ=SESSION, session_id="s", jti="j",
                 issued_at=1, expires_at=9999999999, scopes=tuple(scopes))


# ------------------------------------------------- B1 streaming ---

def test_a_stdout_flood_is_killed_at_the_cap(tmp_path):
    """`yes` floods forever; the tool must kill it at 64K, fail loudly,
    and return long before the 10s timeout. The elapsed bound is the
    regression tripwire: unbounded buffering would sit the full timeout
    (and eat gigabytes doing it)."""
    from safety_gate.tools.shell import MAX_OUTPUT_BYTES, exec_

    proposal = normalize(ToolProposal(tool="shell.exec", target=YES_BIN,
                                      args={"argv": [YES_BIN]}))
    start = time.monotonic()
    result = exec_(proposal, {"timeout_seconds": 10})
    elapsed = time.monotonic() - start
    assert result.ok is False
    assert result.summary["output_capped"] is True
    assert len(result.output.encode()) <= MAX_OUTPUT_BYTES + 256
    assert "process killed" in result.output
    assert elapsed < 9, f"flood took {elapsed:.1f}s — streaming regressed"


def test_communicate_bounded_reaps_and_pins_streams():
    """Direct helper proof, both streams + normal exit + timeout: no
    zombies left behind in any outcome (poll() is not None)."""
    from safety_gate.tools.shell import _communicate_bounded

    flood = subprocess.Popen(
        [YES_BIN], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL, start_new_session=True)
    out, err, timed_out, capped = _communicate_bounded(flood, 10, 65536)
    assert capped and not timed_out and len(out) == 65536
    assert flood.poll() is not None

    noise = subprocess.Popen(
        [SH_BIN, "-c", "yes 1>&2"], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        start_new_session=True)
    out, err, timed_out, capped = _communicate_bounded(noise, 10, 65536)
    assert capped and not timed_out and len(err) == 65536
    assert noise.poll() is not None

    quick = subprocess.Popen(
        ["/bin/echo", "hi"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL, start_new_session=True)
    out, err, timed_out, capped = _communicate_bounded(quick, 10, 65536)
    assert (out, err, timed_out, capped) == (b"hi\n", b"", False, False)
    assert quick.poll() == 0

    sleeper = subprocess.Popen(
        ["/bin/sleep", "30"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL, start_new_session=True)
    out, err, timed_out, capped = _communicate_bounded(sleeper, 1, 65536)
    assert timed_out and not capped
    assert sleeper.poll() is not None


def _process_state(pid: int) -> str:
    """One-letter state, or 'gone'. Zombies count as dead below: a
    SIGKILLed grandchild reparents to init, and only init can reap it —
    the gate's guarantee is that the tree is KILLED, not that a
    Docker-without-init host reaps the bodies."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "gone"
    except PermissionError:
        pass  # exists, owned by another uid — check state below
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():  # Linux: authoritative, no subprocess needed
        try:
            return stat.read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, IndexError):
            return "gone"  # exited between the signal check and the read
    # macOS-only fallback (/proc handled above): resolve, never trust PATH.
    ps_bin = shutil.which("ps")
    if ps_bin is None:
        pytest.skip("neither /proc nor ps can observe process state here")
    out = subprocess.run(
        [ps_bin, "-o", "state=", "-p", str(pid)],
        capture_output=True, text=True).stdout.strip()
    return out.split()[0][:1] if out else "gone"


def test_a_timeout_reaps_grandchildren_too(tmp_path):
    """Descendant cleanup: the timed-out group dies whole — the parent
    shell AND the grandchild it spawned are both killed. Polls briefly:
    SIGKILL delivery is async, so an instant check would be timing, not
    verification; the 5s bound is ~100x generous and returns at once on
    success."""
    from safety_gate.tools.shell import exec_

    base = tmp_path.resolve()
    script = base / "spawner.sh"
    script.write_text(
        "echo $$ > parent.pid\nsleep 30 & echo $! > child.pid\nwait\n")
    # Scripts are refused as direct targets since G11/F11: the pinned
    # target is the interpreter binary, the script an argument — the
    # descendant-cleanup shape under test is unchanged.
    proposal = normalize(ToolProposal(
        tool="shell.exec", target=SHELL_BIN,
        args={"argv": [SHELL_BIN, str(script)], "cwd": str(base)}))
    result = exec_(proposal, {"timeout_seconds": 2})
    assert result.ok is False
    assert result.summary["timed_out"] is True
    for pid_file in ("parent.pid", "child.pid"):
        pid = int((base / pid_file).read_text().strip())
        deadline = time.monotonic() + 5
        state = _process_state(pid)
        while state not in ("gone", "Z") and time.monotonic() < deadline:
            time.sleep(0.05)
            state = _process_state(pid)
        assert state in ("gone", "Z"), (
            f"PID from {pid_file} survived the group kill (state {state})")


# ------------------------------------------------- B4 rlimits ---

def test_preexec_limits_land_in_the_child():
    """The child echoes its own rlimits: FSIZE/NPROC/CPU must show the
    factory's values on every platform. AS is asserted Linux-only —
    macOS refuses to set it (probed), and the echo completing at all
    proves the preexec survived there."""
    probe = ("import resource, json, sys; print(json.dumps({"
             "'fsize': resource.getrlimit(resource.RLIMIT_FSIZE),"
             "'nproc': resource.getrlimit(resource.RLIMIT_NPROC),"
             "'cpu': resource.getrlimit(resource.RLIMIT_CPU),"
             "'as': (resource.getrlimit(resource.RLIMIT_AS)[0]"
             " if sys.platform != 'darwin' else None)}))")
    proc = subprocess.Popen(
        [sys.executable, "-c", probe],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL, start_new_session=True,
        preexec_fn=child_limits(5))
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0
    got = json.loads(out.decode())
    assert got["fsize"] == [256 * 1024 * 1024, 256 * 1024 * 1024]
    assert got["nproc"] == [512, 1024]
    assert got["cpu"] == [35, 65]
    if sys.platform == "linux":
        assert got["as"] == 512 * 1024 * 1024


# ------------------------------------------------- B2 ceiling ---

def _read_policy(ws, cap: int) -> Policy:
    return Policy(
        version=1,
        rules=(Rule(id="read-ws", tool="fs.read",
                    target=TargetMatcher(under=(ws,)),
                    args={"max_bytes": cap}),),
        session_ttl_seconds=900,
        escalation_ttl_seconds=300,
    )


def test_a_gigabyte_policy_cap_clamps_in_the_decision(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "f.txt").write_text("x\n")
    policy = _read_policy(ws, 1024 ** 3)
    grant = _grant([ScopeEntry("fs.read", TargetMatcher(under=(ws,)))])
    proposal = normalize(ToolProposal(tool="fs.read",
                                      target=str(ws / "f.txt"), args={}))
    decision = evaluate(policy, grant, proposal)
    assert decision.effect.value == "allow", decision.detail
    assert decision.obligations["max_bytes"] == EFFECTIVE_MAX_BYTES
    assert EFFECTIVE_MAX_BYTES == 16 * 1024 * 1024


def test_an_oversized_read_truncates_at_the_ceiling(harness, tmp_path):
    """A 20MB file under a 1GB-cap rule: allowed, executed, truncated at
    16 MiB — the transient stays survivable no matter the policy."""
    ws = harness.workspace
    big = ws / "big.txt"
    big.write_text("a" * (20 * 1024 * 1024))
    read_rule = Rule(id="read-huge", tool="fs.read",
                     target=TargetMatcher(under=(ws,)),
                     args={"max_bytes": 1024 ** 3})
    harness.gate.policy = replace(harness.policy, rules=(read_rule,))
    token = harness.session_token(scopes=[
        ScopeEntry("fs.read", TargetMatcher(under=(ws,)))])
    response = harness.gate.dispatch({"tool": "fs.read", "target": str(big)},
                                     token)
    assert response.allowed, response.error
    assert response.output == "a" * EFFECTIVE_MAX_BYTES


# ------------------------------------------------- B3 budgets ---

def test_action_budget_exhaustion_denies_without_a_ticket(harness):
    harness.gate.policy = replace(harness.policy, max_actions_per_session=3)
    token = harness.session_token()
    target = str(harness.workspace / "notes.txt")
    for _ in range(3):
        response = harness.gate.dispatch({"tool": "fs.read", "target": target},
                                         token)
        assert response.allowed, response.error
    spent = harness.gate.dispatch({"tool": "fs.read", "target": target}, token)
    assert not spent.allowed
    assert spent.decision.reason == DenyReason.SESSION_BUDGET_EXHAUSTED.value
    assert spent.ticket is None, "budget exhaustion is not escalatable"


def test_write_budget_counts_proposed_bytes(harness):
    harness.gate.policy = replace(harness.policy, max_write_bytes_per_session=10)
    token = harness.session_token()
    first = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(harness.workspace / "a.txt"),
         "args": {"content": "123456"}}, token)
    assert first.allowed, first.error
    second = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(harness.workspace / "b.txt"),
         "args": {"content": "123456"}}, token)
    assert not second.allowed
    assert second.decision.reason == DenyReason.SESSION_BUDGET_EXHAUSTED.value
    assert not (harness.workspace / "b.txt").exists()


def test_denials_spend_budget_too(harness):
    """Denials write audit records, and the audit log is one of the
    bounded resources — so the reserve happens before the decision."""
    token = harness.session_token()
    denied = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")},
        token)
    assert not denied.allowed
    budget_dir = harness.state / "session-budget"
    files = list(budget_dir.iterdir())
    assert len(files) == 1
    record = json.loads(files[0].read_text())
    assert record["actions"] == 1


def test_ledger_names_cannot_escape_the_directory(tmp_path):
    """Session ids are operator-supplied: a traversal string must land
    inside the directory as an opaque hashed name — and still budget
    correctly (same bucket across calls)."""
    ledger = SessionBudget(tmp_path / "budgets")
    assert ledger.try_reserve("../../evil", 0, 2, 100) is None
    assert ledger.try_reserve("../../evil", 0, 2, 100) is None
    assert ledger.try_reserve("../../evil", 0, 2, 100) is not None
    assert (tmp_path / "evil").exists() is False
    names = [p.name for p in (tmp_path / "budgets").iterdir()]
    assert len(names) == 1 and names[0].startswith("h-")


def test_a_corrupt_record_resets_rather_than_bricking(tmp_path):
    """Trusted state, so corruption means operator edit or disk fault —
    availability wins and the session starts over."""
    ledger = SessionBudget(tmp_path / "budgets")
    assert ledger.try_reserve("s1", 0, 10, 100) is None
    (tmp_path / "budgets" / "s1.json").write_text("not json{{")
    assert ledger.try_reserve("s1", 0, 10, 100) is None
    record = json.loads((tmp_path / "budgets" / "s1.json").read_text())
    assert record["actions"] == 1


def test_idle_records_are_pruned(tmp_path):
    ledger = SessionBudget(tmp_path / "budgets")
    assert ledger.try_reserve("old", 0, 10, 100) is None
    stale = tmp_path / "budgets" / "old.json"
    eight_days = time.time() - 8 * 24 * 3600
    os.utime(stale, (eight_days, eight_days))
    assert ledger.try_reserve("new", 0, 10, 100) is None
    assert stale.exists() is False
    assert (tmp_path / "budgets" / "new.json").exists()


def test_policy_budget_keys_parse_and_validate(tmp_path):
    good = tmp_path / "good.yaml"
    good.write_text(
        "version: 1\ndefaults:\n  session_ttl_seconds: 900\n"
        "  escalation_ttl_seconds: 300\n  max_actions_per_session: 50\n"
        "  max_write_bytes_per_session: 1024\n"
        "rules:\n  - id: r\n    tool: fs.read\n    target:\n"
        "      under: [\"/tmp\"]\n")
    policy = load_policy(good)
    assert policy.max_actions_per_session == 50
    assert policy.max_write_bytes_per_session == 1024
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "version: 1\ndefaults:\n  session_ttl_seconds: 900\n"
        "  escalation_ttl_seconds: 300\n  max_actions_per_session: -3\n"
        "rules:\n  - id: r\n    tool: fs.read\n    target:\n"
        "      under: [\"/tmp\"]\n")
    with pytest.raises(PolicyError):
        load_policy(bad)


# ------------------------------------------------- B5 small bounds ---

def test_dashboard_holds_only_recent_loud_in_memory(tmp_path):
    """3000 loud records through summarize(): behavior keeps the newest
    25 — and tracemalloc proves the old accumulate-then-slice is gone
    (old shape held ~2MB here; the deque holds ~50KB)."""
    import tracemalloc

    from safety_gate.audit import AuditLog
    from safety_gate.dashboard import MAX_RECENT, summarize

    log = AuditLog(tmp_path / "audit.log")
    for i in range(3000):
        log.append("decision", {"loud": True, "n": i,
                                "decision": {"effect": "deny"}})
    tracemalloc.start()
    try:
        summary = summarize(log)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(summary.recent_loud) == MAX_RECENT == 25
    assert summary.recent_loud[0]["seq"] is not None
    assert peak < 1024 * 1024, f"summarize peaked at {peak} bytes"
