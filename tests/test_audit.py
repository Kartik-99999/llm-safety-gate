"""The audit log.

Two claims under test: the PEP writes a record for every decision including the
ones nobody would want written, and the chain notices if someone goes back and
edits it.
"""

from __future__ import annotations

import json

from safety_gate.audit import AuditLog

from conftest import ALLOWED_BIN


def _decisions(harness):
    return [r for r in harness.audit.records() if r["event"] == "decision"]


def test_allows_are_logged(harness):
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    records = _decisions(harness)
    assert len(records) == 1
    assert records[0]["body"]["decision"]["effect"] == "allow"
    assert records[0]["body"]["decision"]["matched_rule"] == "read-workspace"


def test_denials_are_logged_loudly(harness):
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    records = _decisions(harness)
    assert records[0]["body"]["decision"]["effect"] == "deny"
    assert records[0]["body"]["loud"] is True


def test_a_denial_with_no_valid_token_is_still_logged(harness):
    """The case an attacker most wants unlogged."""
    harness.gate.dispatch({"tool": "fs.read", "target": "/etc/passwd"}, "garbage")
    records = _decisions(harness)
    assert len(records) == 1
    assert records[0]["body"]["session_id"] == "<unverified>"


def test_execution_is_logged_separately_from_the_decision(harness):
    """Decision first, then execution — so a crash mid-action still leaves the
    record of what was authorized."""
    token = harness.session_token()
    harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, str(harness.workspace)]},
        },
        token,
    )
    events = [r["event"] for r in harness.audit.records()]
    assert events == ["decision", "execution"]


def test_the_log_records_a_digest_not_the_file_contents(harness):
    """An audit log that inlines every file it read is a privacy problem and
    unreadable besides."""
    secret = "correct horse battery staple"
    token = harness.session_token()
    path = harness.workspace / "notes.txt"
    path.write_text(secret)
    harness.gate.dispatch({"tool": "fs.read", "target": str(path)}, token)

    blob = harness.audit.path.read_text()
    assert secret not in blob
    execution = [r for r in harness.audit.records() if r["event"] == "execution"][0]
    assert len(execution["body"]["summary"]["content_sha256"]) == 64


def test_chain_verifies_over_a_mixed_run(harness):
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    harness.gate.dispatch({"tool": "nope", "target": "/x"}, token)

    result = harness.audit.verify()
    assert result.ok, result.detail
    assert result.records >= 4


def test_editing_a_record_breaks_the_chain(harness):
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert harness.audit.verify().ok

    lines = harness.audit.path.read_text().splitlines()
    record = json.loads(lines[0])
    record["body"]["decision"]["effect"] = "allow"   # rewrite history
    lines[0] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    harness.audit.path.write_text("\n".join(lines) + "\n")

    result = harness.audit.verify()
    assert not result.ok
    assert "do not match its own hash" in result.detail


def test_deleting_a_record_breaks_the_chain(harness):
    """The tamper that matters: quietly dropping the line that recorded you."""
    token = harness.session_token()
    for _ in range(3):
        harness.gate.dispatch(
            {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
        )
    assert harness.audit.verify().ok

    lines = harness.audit.path.read_text().splitlines()
    del lines[1]
    harness.audit.path.write_text("\n".join(lines) + "\n")

    result = harness.audit.verify()
    assert not result.ok


def test_truncating_the_log_is_detected_only_via_the_sequence(harness, tmp_path):
    """Honest limitation, pinned as a test: dropping records off the *end*
    leaves a self-consistent chain. Detecting that needs an external anchor —
    a signed head published somewhere the writer cannot reach. P1."""
    log = AuditLog(tmp_path / "a.log")
    for i in range(4):
        log.append("decision", {"n": i})
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:2]) + "\n")
    assert log.verify().ok is True   # this is the gap, stated rather than hidden


def test_empty_log_verifies(tmp_path):
    log = AuditLog(tmp_path / "a.log")
    result = log.verify()
    assert result.ok and result.records == 0


def test_records_are_sequential_and_chained(tmp_path):
    log = AuditLog(tmp_path / "a.log")
    first = log.append("decision", {"n": 1})
    second = log.append("decision", {"n": 2})
    assert first["seq"] == 1 and second["seq"] == 2
    assert second["prev"] == first["hash"]
    assert first["prev"] == "0" * 64


def test_log_file_is_not_world_readable(harness):
    mode = harness.audit.path.stat().st_mode & 0o777
    assert mode == 0o600
