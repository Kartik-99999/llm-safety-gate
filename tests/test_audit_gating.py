"""An action that cannot be recorded does not happen.

The audit log exists because an agent's self-report is not evidence (§9,
Replit). That guarantee is only worth something if the log write is a
*precondition* of acting rather than a courtesy performed alongside it — a
gate that silently keeps working when its recorder breaks has the same shape
as the failure it was built to prevent.

These tests break the log on purpose and assert the side effect never lands.
"""

from __future__ import annotations

import os
import stat

import pytest

from safety_gate.decision import DenyReason
from safety_gate.pep import AuditWriteFailure

from conftest import ALLOWED_BIN


def _break_log(harness, exc=None):
    """Make every audit write fail, the way a full disk would."""
    def boom(*args, **kwargs):
        raise exc or OSError(28, "No space left on device")

    harness.audit.append = boom


# ------------------------------------------------- the write gates the action

def test_a_failed_log_write_prevents_a_file_from_being_written(harness):
    token = harness.session_token()
    target = harness.workspace / "should-not-exist.txt"
    _break_log(harness)

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "side effect"}},
        token,
    )

    assert not response.allowed
    assert response.decision.reason == DenyReason.AUDIT_WRITE_FAILED.value
    assert not target.exists(), "the action ran despite having no audit record"


def test_a_failed_log_write_prevents_a_subprocess_from_running(harness):
    """The same guarantee for the tool that can reach outside this process."""
    token = harness.session_token()
    canary = harness.workspace / "canary"
    _break_log(harness)

    response = harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, str(harness.workspace)]},
        },
        token,
    )

    assert not response.allowed
    assert response.decision.reason == DenyReason.AUDIT_WRITE_FAILED.value
    assert not canary.exists()


def test_a_failed_log_write_does_not_leak_file_contents(harness):
    """A read is an action too — an unrecorded one must not return data."""
    token = harness.session_token()
    _break_log(harness)

    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )

    assert not response.allowed
    assert "hello from the workspace" not in response.output


def test_the_refusal_is_returned_not_raised(harness):
    """Fail-closed has to be a decision the gate makes, not an exception that
    happens to escape. A caller wrapping dispatch in `except Exception` must
    not be able to turn this into a shrug."""
    token = harness.session_token()
    _break_log(harness)

    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert isinstance(response.allowed, bool) and not response.allowed
    assert "audit log write failed" in response.error


def test_any_exception_from_the_logger_fails_closed(harness):
    """Not just OSError. A logger that raises anything at all is a broken
    logger, and a broken logger is a closed gate."""
    for exc in (RuntimeError("boom"), MemoryError(), ValueError("nope")):
        token = harness.session_token()
        target = harness.workspace / "nope.txt"
        _break_log(harness, exc)
        response = harness.gate.dispatch(
            {"tool": "fs.write", "target": str(target), "args": {"content": "x"}}, token
        )
        assert not response.allowed
        assert response.decision.reason == DenyReason.AUDIT_WRITE_FAILED.value
        assert not target.exists()


def test_a_denial_with_a_broken_log_is_still_a_denial(harness):
    """Fail-closed in both directions: no record, no action, either way."""
    token = harness.session_token()
    _break_log(harness)
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    assert not response.allowed
    assert "do not read me" not in response.output


def test_no_escalation_ticket_is_created_when_the_log_is_broken(harness):
    """The ticket is a file appearing on disk. Nothing side-effecting should
    precede the decision record — including the paperwork."""
    token = harness.session_token()
    _break_log(harness)
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    assert harness.escalations.list() == []


# ------------------------------------------------- real filesystem, not a mock

@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
def test_an_unwritable_log_file_stops_the_gate(harness):
    """The mocked tests prove the branch; this proves the real failure mode
    reaches it, through the actual open() call."""
    token = harness.session_token()
    target = harness.workspace / "unwritable-run.txt"

    # Read-only log file and read-only containing directory: `open(.., "a+")`
    # now fails with EACCES for a non-root user.
    log_path = harness.audit.path
    log_path.chmod(stat.S_IRUSR)
    log_path.parent.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        response = harness.gate.dispatch(
            {"tool": "fs.write", "target": str(target), "args": {"content": "x"}},
            token,
        )
        assert not response.allowed
        assert response.decision.reason == DenyReason.AUDIT_WRITE_FAILED.value
        assert not target.exists()
    finally:
        log_path.parent.chmod(stat.S_IRWXU)
        log_path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_recovery_once_the_log_works_again(harness):
    """A transient failure must not leave the gate stuck shut."""
    token = harness.session_token()
    original = harness.audit.append
    _break_log(harness)
    assert not harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    ).allowed

    harness.audit.append = original
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed
    assert harness.audit.verify().ok


# --------------------------------------- the one case that cannot be prevented

def test_a_failed_outcome_write_is_reported_not_hidden(harness, monkeypatch):
    """If the log breaks *after* the action, the action really did happen and
    reporting a refusal would be its own falsehood. The authorization record is
    already durable; what is lost is the outcome, and the response says so."""
    token = harness.session_token()
    target = harness.workspace / "written.txt"

    real_append = harness.audit.append
    calls = {"n": 0}

    def fail_on_the_execution_record(event, body):
        calls["n"] += 1
        if event == "execution":
            raise OSError(28, "No space left on device")
        return real_append(event, body)

    harness.audit.append = fail_on_the_execution_record

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "x"}}, token
    )

    assert response.allowed
    assert response.audit_incomplete is True
    assert "audit incomplete" in response.error
    assert target.exists()   # it genuinely happened; we do not pretend otherwise

    # And the decision that authorized it is on disk, chain intact.
    harness.audit.append = real_append
    decisions = [r for r in harness.audit.records() if r["event"] == "decision"]
    assert decisions[-1]["body"]["decision"]["effect"] == "allow"
    assert harness.audit.verify().ok


def test_record_helper_wraps_failures_in_one_exception_type(harness):
    """Every log write goes through one helper, so 'the write failed' cannot be
    handled in one branch and forgotten in another."""
    _break_log(harness, RuntimeError("disk gremlins"))
    with pytest.raises(AuditWriteFailure, match="disk gremlins"):
        harness.gate._record("decision", {"x": 1})


def test_an_oversized_proposal_is_refused_before_authentication(harness):
    """A 2MB 'proposal' must not be parsed, normalized, digested or logged
    in full: refused as malformed, with no ticket and no policy evaluation."""
    from safety_gate.decision import DenyReason

    token = harness.session_token()
    big = {"tool": "fs.read", "target": "/x", "args": {"pad": "y" * (2 * 1024 * 1024)}}
    response = harness.gate.dispatch(big, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.MALFORMED_PROPOSAL.value
    assert "exceeds" in response.decision.detail
    assert response.ticket is None
    # The log records the refusal, not the megabytes.
    assert harness.audit.path.stat().st_size < 1024 * 1024


def test_a_denial_without_a_working_ticket_store_still_refuses(harness):
    """The decision record is already durable when the ticket store fails,
    so dispatch degrades to 'denied without a ticket' instead of raising."""
    import shutil

    shutil.rmtree(harness.escalations.dir)
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    assert not response.allowed
    assert response.ticket is None
    assert "escalation unavailable" in response.decision.detail
    decisions = [r for r in harness.audit.records() if r["event"] == "decision"]
    assert len(decisions) == 1
