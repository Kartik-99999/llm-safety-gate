"""G09: fault injection — damaged state degrades, never tracebacks.

Every store the dispatch path reads (revocations, spend, budgets, audit,
escalations) is subjected to the three faults: missing, undecodable, and
unreadable. Documented outcomes: missing reads as empty (TTL-bounded,
symmetric with the spend ledger); undecodable is salvaged; unrecordable
fails closed. Viewers (dashboard, tail) render through torn logs.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import pytest

from safety_gate.audit import AuditLog
from safety_gate.budgets import SessionBudget
from safety_gate.cli import cmd_audit
from safety_gate.dashboard import render_html, render_text, summarize
from safety_gate.decision import DenyReason, deny
from safety_gate.escalation import EscalationStore
from safety_gate.normalize import normalize
from safety_gate.proposal import ToolProposal
from safety_gate.tokens import RevocationList, SpendLedger

from conftest import make_stub_gate

ROOT_SKIP = pytest.mark.skipif(os.geteuid() == 0,
                               reason="root ignores file permissions")


# ------------------------------------------------- revocation faults

def test_revoked_missing_file_reads_as_empty(tmp_path):
    revoked = RevocationList(tmp_path / "revoked")
    (tmp_path / "revoked").unlink()
    assert revoked.revoked("s", "j") is False


def test_revoked_salvages_intact_entries_from_garbage(tmp_path):
    path = tmp_path / "revoked"
    revoked = RevocationList(path)
    path.write_bytes(b"session:abc\n\xff\xfe garbage \x00 binary\njti:zz\n")
    assert revoked.revoked("abc", "q") is True
    assert revoked.revoked("q", "zz") is True
    assert revoked.revoked("other", "other") is False


@ROOT_SKIP
def test_revoked_unreadable_file_fails_closed(tmp_path):
    path = tmp_path / "revoked"
    revoked = RevocationList(path)
    os.chmod(path, 0)
    try:
        assert revoked.revoked("s", "j") is True
    finally:
        os.chmod(path, 0o600)


def test_revoke_lands_on_a_damaged_file_instead_of_raising(tmp_path):
    """The operator pulling a session mid-incident needs the write, not a
    codec traceback from the dedup read."""
    path = tmp_path / "revoked"
    revoked = RevocationList(path)
    path.write_bytes(b"\xff\xfe damaged\n")
    revoked.revoke_session("s1")  # must not raise
    assert revoked.revoked("s1", "j") is True


# ----------------------------------------------------- spend faults

def test_is_spent_garbage_salvages(tmp_path):
    path = tmp_path / "spent"
    ledger = SpendLedger(path)
    path.write_bytes(b"spent-1\n\xff\xfe\n")
    assert ledger.is_spent("spent-1") is True
    assert ledger.is_spent("fresh") is False


@ROOT_SKIP
def test_is_spent_unreadable_fails_closed(tmp_path):
    path = tmp_path / "spent"
    ledger = SpendLedger(path)
    os.chmod(path, 0)
    try:
        assert ledger.is_spent("j") is True
    finally:
        os.chmod(path, 0o600)


def test_try_spend_claims_through_garbage(tmp_path):
    ledger = SpendLedger(tmp_path / "spent")
    (tmp_path / "spent").write_bytes(b"old\n\xff\xfe\n")
    assert ledger.try_spend("new") is True
    assert ledger.try_spend("old") is False


@ROOT_SKIP
def test_try_spend_unrecordable_fails_closed(tmp_path):
    ledger = SpendLedger(tmp_path / "spent")
    os.chmod(tmp_path / "spent", 0)
    try:
        assert ledger.try_spend("j") is False
    finally:
        os.chmod(tmp_path / "spent", 0o600)


def test_ledger_reads_against_a_directory_fail_closed(tmp_path):
    """A directory where a ledger file should be: open succeeds, read
    raises IsADirectoryError mid-iteration — the inner fault branch,
    failing closed like the open-failure branch."""
    assert SpendLedger(tmp_path).is_spent("j") is True
    assert RevocationList(tmp_path).revoked("s", "j") is True


def test_try_spend_write_failure_fails_closed(tmp_path, monkeypatch):
    """open OK + read OK + write raises ENOSPC: the claim is dead,
    reported as spent, never half-recorded as available. The fault is
    injected at write() with a delegating proxy — /dev/full cannot
    test this branch (its reads never terminate; see below)."""
    import errno

    ledger = SpendLedger(tmp_path / "spent")
    assert ledger.try_spend("seed") is True
    real_open = open

    class _WriteFails:
        def __init__(self, fh):
            self._fh = fh

        def write(self, *args, **kwargs):
            raise OSError(errno.ENOSPC, "No space left on device")

        def __getattr__(self, name):
            return getattr(self._fh, name)

        def __iter__(self):  # dunders bypass __getattr__; delegate by hand
            return iter(self._fh)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self._fh.__exit__(*exc)

    def fake_open(path, *args, **kwargs):
        fh = real_open(path, *args, **kwargs)
        if str(path) == str(ledger.path):
            return _WriteFails(fh)
        return fh

    monkeypatch.setattr("builtins.open", fake_open)
    assert ledger.try_spend("j") is False
    monkeypatch.undo()
    assert (tmp_path / "spent").read_text() == "seed\n"


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="no /dev/full here")
def test_device_ledger_fails_closed_without_reading():
    """/dev/full opens fine but its reads never terminate (infinite NULs,
    no newlines) — line iteration would hang eating RAM until the OOM
    killer fires (Linux CI exit 137). The regularity guard refuses
    before the first read: immediate False, no hang."""
    ledger = SpendLedger(Path("/dev/full"))
    assert ledger.try_spend("j") is False
    assert ledger.is_spent("j") is True


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="no /dev/zero here")
def test_symlinked_device_ledgers_fail_closed_without_reading(tmp_path):
    """A ledger path swapped for a symlink to /dev/zero (infinite NULs):
    every dispatch-path read refuses via the regularity guard instead
    of hanging — spend dead, revocation consulted-closed, revoke loud,
    budget denied."""
    ledger = SpendLedger(tmp_path / "spent")
    (tmp_path / "spent").unlink()
    (tmp_path / "spent").symlink_to(Path("/dev/zero"))
    assert ledger.try_spend("j") is False
    assert ledger.is_spent("j") is True

    revoked = RevocationList(tmp_path / "revoked")
    (tmp_path / "revoked").unlink()
    (tmp_path / "revoked").symlink_to(Path("/dev/zero"))
    assert revoked.revoked("s", "j") is True
    with pytest.raises(OSError, match="not a regular file"):
        revoked.revoke_session("s")

    budget = SessionBudget(tmp_path / "budget")
    record = tmp_path / "budget" / "s.json"
    record.symlink_to(Path("/dev/zero"))
    detail = budget.try_reserve("s", 0, 100, 10 ** 6)
    assert isinstance(detail, str) and "unavailable" in detail


# ---------------------------------------------------- budget faults

@ROOT_SKIP
def test_budget_unwritable_store_denies_with_detail(tmp_path):
    budget = SessionBudget(tmp_path / "budget")
    assert budget.try_reserve("s", 0, 100, 10 ** 6) is None
    # Create path: a fresh session's record cannot be created.
    os.chmod(tmp_path / "budget", 0o555)
    try:
        detail = budget.try_reserve("fresh", 0, 100, 10 ** 6)
    finally:
        os.chmod(tmp_path / "budget", 0o755)
    assert isinstance(detail, str) and "unavailable" in detail


@ROOT_SKIP
def test_budget_readonly_record_denies_with_detail(tmp_path):
    budget = SessionBudget(tmp_path / "budget")
    assert budget.try_reserve("s", 0, 100, 10 ** 6) is None
    # Open path: the existing record cannot be opened for update.
    record = next((tmp_path / "budget").iterdir())
    os.chmod(record, 0o444)
    try:
        detail = budget.try_reserve("s", 0, 100, 10 ** 6)
    finally:
        os.chmod(record, 0o644)
    assert isinstance(detail, str) and "unavailable" in detail


# -------------------------------------------------- dispatch under fault

def test_dispatch_survives_garbage_revocation_file(tmp_path, policy_path, workspace):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    (gate.state / "revoked-grants").write_bytes(b"\xff\xfe\n")
    response = gate.gate.dispatch(
        {"tool": "fs.read", "target": str(workspace / "notes.txt")},
        gate.token)
    assert response.allowed is True  # garbage matches nothing


def test_dispatch_honors_intact_entries_in_garbage(tmp_path, policy_path, workspace):
    from safety_gate.tokens import verify_token

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    session = verify_token(gate.token, gate.gate.public_key).session_id
    (gate.state / "revoked-grants").write_bytes(
        f"session:{session}\n".encode() + b"\xff\xfe undecodable\n")
    response = gate.gate.dispatch(
        {"tool": "fs.read", "target": str(workspace / "notes.txt")},
        gate.token)
    assert response.allowed is False
    assert response.decision.reason == DenyReason.GRANT_REVOKED.value


@ROOT_SKIP
def test_dispatch_denies_when_the_audit_log_is_unwritable(
        tmp_path, policy_path, workspace):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    os.chmod(gate.state / "audit.log", 0o444)
    os.chmod(gate.state, 0o555)
    try:
        response = gate.gate.dispatch(
            {"tool": "fs.read", "target": str(workspace / "notes.txt")},
            gate.token)
    finally:
        os.chmod(gate.state, 0o755)
        os.chmod(gate.state / "audit.log", 0o644)
    assert response.allowed is False
    assert response.decision.reason == DenyReason.AUDIT_WRITE_FAILED.value


@ROOT_SKIP
def test_dispatch_denies_without_ticket_when_escalations_unwritable(
        tmp_path, policy_path, workspace, outside):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    os.chmod(gate.state / "escalations", 0o555)
    try:
        response = gate.gate.dispatch(
            {"tool": "fs.read", "target": str(outside / "secret.txt")},
            gate.token)
    finally:
        os.chmod(gate.state / "escalations", 0o755)
    assert response.allowed is False
    assert response.ticket is None
    assert "escalation unavailable" in response.decision.detail


def test_dispatch_denies_a_symlink_loop_target(tmp_path, policy_path, workspace):
    """A loop in the target resolves to RuntimeError inside pathlib; the
    gate must report it as a normalization denial, not a traceback."""
    loop_a = tmp_path / "loop-a"
    loop_b = tmp_path / "loop-b"
    os.symlink(loop_b, loop_a)
    os.symlink(loop_a, loop_b)
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    response = gate.gate.dispatch(
        {"tool": "fs.read", "target": str(loop_a / "x")}, gate.token)
    assert response.allowed is False
    assert response.decision.reason == DenyReason.NORMALIZATION_FAILED.value


@ROOT_SKIP
def test_dispatch_denies_when_budgets_unavailable(
        tmp_path, policy_path, workspace):
    budget = SessionBudget(tmp_path / "state" / "budget")
    gate = make_stub_gate(tmp_path, policy_path, workspace, budget=budget)
    os.chmod(tmp_path / "state" / "budget", 0o555)
    try:
        response = gate.gate.dispatch(
            {"tool": "fs.read", "target": str(workspace / "notes.txt")},
            gate.token)
    finally:
        os.chmod(tmp_path / "state" / "budget", 0o755)
    assert response.allowed is False
    assert response.decision.reason == \
        DenyReason.SESSION_BUDGET_EXHAUSTED.value
    assert "unavailable" in response.decision.detail


# ------------------------------------------------- viewers under fault

def _torn_log(tmp_path: Path) -> AuditLog:
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    log.append("note", {"n": 2})
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(b'{"torn": "fragmen')
    return log


def test_dashboard_renders_through_a_torn_log(tmp_path):
    log = _torn_log(tmp_path)
    summary = summarize(log)  # must not raise
    assert summary.unreadable_lines == 1
    assert summary.records == 2
    assert summary.verified is False
    text = render_text(summary)
    assert "could not be parsed" in text
    html = render_html(summary)
    assert "could not be parsed" in html


def test_dashboard_clean_log_reports_zero_unreadable(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    summary = summarize(log)
    assert summary.unreadable_lines == 0
    assert "could not be parsed" not in render_text(summary)


def test_audit_tail_warns_and_skips_past_torn_lines(tmp_path, capsys):
    """Viewers skip torn lines (dashboard parity) instead of stopping
    at them: records on both sides of a mid-log tear still render, and
    stderr names the skipped count. `gate audit verify` stays the
    verdict."""
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    log.append("note", {"n": 2})
    raw = (tmp_path / "audit.log").read_bytes().splitlines(keepends=True)
    raw.insert(1, b'{"torn": "fragmen\n')
    (tmp_path / "audit.log").write_bytes(b"".join(raw))
    args = argparse.Namespace(home=str(tmp_path), policy=str(tmp_path / "p"),
                              audit_command="tail", n=20)
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "audit.log").rename(tmp_path / "state" / "audit.log")
    assert cmd_audit(args) == 0
    out = capsys.readouterr()
    assert "1 unreadable line(s)" in out.err
    assert out.out.count("note") == 2


def _log_with_raw_line(tmp_path: Path, line: str) -> AuditLog:
    """One genuine record plus one raw (possibly adversarial) line."""
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    with open(tmp_path / "audit.log", "a", encoding="utf-8") as fh:
        fh.write(line if line.endswith("\n") else line + "\n")
    return log


def _run_tail(tmp_path: Path) -> int:
    args = argparse.Namespace(home=str(tmp_path), policy=str(tmp_path / "p"),
                              audit_command="tail", n=20)
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "audit.log").rename(tmp_path / "state" / "audit.log")
    return cmd_audit(args)


_TOP_LEVEL_HOSTILE = [
    {"seq": "2", "ts": "t", "event": "note", "body": {}},   # seq not int
    {"seq": None, "ts": "t", "event": "note", "body": {}},  # seq null
    {"seq": [2], "ts": "t", "event": "note", "body": {}},   # seq list
    {"seq": 2, "ts": "t", "event": 5, "body": {}},          # event not str
    {"seq": 2, "event": "note", "body": {}},                # ts missing
    {"seq": 2, "ts": 5, "event": "note", "body": {}},        # ts not str
    {"seq": 2, "ts": None, "event": "note", "body": {}},     # ts null
    {"seq": 2, "ts": "t", "event": "note"},                 # body missing
    {"seq": 2, "ts": "t", "event": "note", "body": "x"},    # body not mapping
    {"seq": 2, "ts": "t", "event": "note", "body": None},   # body null
    {"seq": 2, "ts": "t", "event": "note", "body": []},     # body list
]


@pytest.mark.parametrize("line", _TOP_LEVEL_HOSTILE)
def test_viewers_skip_top_level_hostile_lines(tmp_path, capsys, line):
    """Writer-shaped almost: one top-level field off-shape → both
    viewers skip+count (never crash, never tally as a record)."""
    import json

    _log_with_raw_line(tmp_path, json.dumps(line))
    log = AuditLog(tmp_path / "audit.log")
    summary = summarize(log)
    assert summary.records == 1
    assert summary.unreadable_lines == 1
    assert _run_tail(tmp_path) == 0
    out = capsys.readouterr()
    assert "1 unreadable line(s)" in out.err
    assert out.out.count("note") == 1


_NESTED_HOSTILE = [
    {"decision": "x", "proposal": "y", "signals": "z"},       # strings
    {"decision": None, "proposal": None, "signals": None},    # nulls
    {"decision": 7, "proposal": [1], "signals": [["l"]]},     # misc shapes
    {"signals": {"jailbreak": "not-a-signal"}},               # signal not mapping
    {"signals": {"jailbreak": None}},                         # signal null
    {"signals": {"jailbreak": {"flags": 5}}},                 # flags not list
    {"signals": {"jailbreak": {"label": 1, "flags": "xx"}}},  # label not str
    {"decision": {"flags": 7, "effect": "allow"}, "loud": True},  # loud+bad flags
    {"decision": {"flags": [5, {"x": 1}], "effect": "deny"},  # non-str flags
     "loud": True},
    {"decision": {"effect": ["allow"], "reason": {"r": 1}}},  # effect/reason shapes
    {"proposal": {"tool": None, "target": 0}},                # tool/target shapes
    {"signals": {"bogus_lane": {"label": "x", "flags": []}}},  # unknown lane
]


@pytest.mark.parametrize("body", _NESTED_HOSTILE)
def test_viewers_degrade_nested_hostile_decisions(tmp_path, capsys, body):
    """Writer-shaped top level with adversarial leaves: the record still
    counts (top level held) and both viewers render it — per-field
    degradation, never a crash. Both dashboard formats render too: a
    summarize() result must always be render-safe."""
    import json

    from safety_gate.dashboard import render_html, render_text

    line = {"seq": 2, "ts": "2026-08-02T15:04:05Z", "event": "decision",
            "prev": "p", "body": body, "hash": "h"}
    _log_with_raw_line(tmp_path, json.dumps(line))
    log = AuditLog(tmp_path / "audit.log")
    summary = summarize(log)
    assert summary.records == 2
    assert summary.unreadable_lines == 0
    assert render_html(summary)
    assert render_text(summary)
    assert _run_tail(tmp_path) == 0
    out = capsys.readouterr()
    assert out.err == ""
    assert out.out.count("decision") == 1


@pytest.mark.parametrize("checkpoint_field", ["x", None, 5, ["s"]])
def test_viewers_degrade_hostile_checkpoint_body(tmp_path, capsys,
                                                 checkpoint_field):
    """`checkpoint` leaf off-shape: tail's `attested head` line degrades
    instead of crashing (`None.get` was a genuine KeyError/AttributeError
    family member)."""
    import json

    line = {"seq": 2, "ts": "t", "event": "checkpoint", "prev": "p",
            "body": {"checkpoint": checkpoint_field}, "hash": "h"}
    _log_with_raw_line(tmp_path, json.dumps(line))
    assert summarize(AuditLog(tmp_path / "audit.log")).records == 2
    assert _run_tail(tmp_path) == 0
    out = capsys.readouterr()
    assert out.err == ""
    assert "attested head None" in out.out


def test_audit_tail_renders_every_event_shape(tmp_path, capsys):
    """Each event family has a summary branch; a log holding all of them
    renders without KeyErrors and without dropping families."""
    from safety_gate.audit import (EVENT_CHECKPOINT, EVENT_DECISION,
                                   EVENT_ESCALATION, EVENT_EXECUTION,
                                   EVENT_SESSION)

    log = AuditLog(tmp_path / "audit.log")
    log.append(EVENT_DECISION, {"decision": {"effect": "deny", "reason": "x"},
                                "proposal": {"tool": "fs.read",
                                             "target": "/tmp/f"}})
    log.append(EVENT_EXECUTION, {"ok": True, "summary": {"bytes_read": 3}})
    log.append(EVENT_ESCALATION, {"action": "opened",
                                  "ticket_id": "esc-1"})
    log.append(EVENT_SESSION, {"action": "revoked", "session_id": "s"})
    log.append(EVENT_CHECKPOINT, {"checkpoint": {"seq": 5}})
    args = argparse.Namespace(home=str(tmp_path), policy=str(tmp_path / "p"),
                              audit_command="tail", n=20)
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "audit.log").rename(tmp_path / "state" / "audit.log")
    assert cmd_audit(args) == 0
    out = capsys.readouterr().out
    for event in (EVENT_DECISION, EVENT_EXECUTION, EVENT_ESCALATION,
                  EVENT_SESSION, EVENT_CHECKPOINT):
        assert event in out


def test_resolving_a_settled_ticket_is_a_clean_error(tmp_path):
    """resolve() on a non-pending ticket raises ValueError (which the CLI
    maps to `error:` + exit 2), never silently re-settles it."""
    from safety_gate.escalation import REJECTED

    store = EscalationStore(tmp_path / "escalations")
    proposal = normalize(ToolProposal("fs.read", target="/tmp/x"))
    ticket = store.open_ticket("s", proposal,
                               deny(DenyReason.NO_POLICY_RULE, "t"))
    store.resolve(ticket.ticket_id, REJECTED, None)
    with pytest.raises(ValueError, match="made once"):
        store.resolve(ticket.ticket_id, REJECTED, None)
    assert store.load(ticket.ticket_id).status == REJECTED


@ROOT_SKIP
def test_ticket_save_into_unwritable_dir_raises(tmp_path):
    store = EscalationStore(tmp_path / "escalations")
    proposal = normalize(ToolProposal("fs.read", target="/tmp/x"))
    os.chmod(tmp_path / "escalations", 0o555)
    try:
        with pytest.raises(OSError):
            store.open_ticket("s", proposal,
                              deny(DenyReason.NO_POLICY_RULE, "t"))
    finally:
        os.chmod(tmp_path / "escalations", 0o755)


def test_ticket_save_failure_cleans_its_temp_file(tmp_path):
    """A save that fails after creating its temp file removes the temp,
    so a later listing never trips over the litter."""
    from unittest import mock

    store = EscalationStore(tmp_path / "escalations")
    proposal = normalize(ToolProposal("fs.read", target="/tmp/x"))
    with mock.patch.object(os, "replace",
                           side_effect=OSError("simulated replace failure")):
        with pytest.raises(OSError, match="simulated replace failure"):
            store.open_ticket("s", proposal,
                              deny(DenyReason.NO_POLICY_RULE, "t"))
    leftovers = list((tmp_path / "escalations").glob(".*.tmp"))
    assert leftovers == []
    assert store.list() == []
