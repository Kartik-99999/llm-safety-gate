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


# ------------------------------------------------- the >64KB brick, closed

def test_a_record_bigger_than_the_old_window_does_not_brick_the_log(tmp_path):
    """Regression: the tail reader used a fixed 64KB window and parsed its
    final fragment, so one record over 64KB made every later append raise —
    and the PEP therefore denied every later action, permanently."""
    log = AuditLog(tmp_path / "a.log")
    log.append("decision", {"n": 1})
    big = log.append("decision", {"blob": "x" * 200_000})
    assert big["seq"] == 2
    nxt = log.append("decision", {"n": 3})
    assert nxt["seq"] == 3
    assert nxt["prev"] == big["hash"]
    assert log.verify().ok is True


def test_a_giant_first_record_still_chains(tmp_path):
    """The window can also start mid-record when the file *begins* with a
    giant line: the reader must walk back to the start of the file."""
    log = AuditLog(tmp_path / "a.log")
    big = log.append("decision", {"blob": "y" * 300_000})
    nxt = log.append("decision", {"n": 2})
    assert (big["seq"], nxt["seq"]) == (1, 2)
    assert nxt["prev"] == big["hash"]
    assert log.verify().ok is True


def test_an_oversized_denied_proposal_does_not_brick_the_gate(harness):
    """End to end: a denied proposal with a 100KB target writes a >64KB
    decision record — and the session must survive it. (Allowed writes are
    policy-capped far below this; denials are the path that can still carry
    attacker-sized strings into the log.)"""
    token = harness.session_token()
    first = harness.gate.dispatch(
        {"tool": "fs.read", "target": "/nowhere/" + "x" * 100_000}, token
    )
    assert not first.allowed
    assert any(
        len(line) > 65536 for line in harness.audit.path.read_text().splitlines()
    ), "test setup failed to produce a >64KB record"
    second = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert second.allowed, f"gate bricked after an oversized denial: {second.error}"
    assert harness.audit.verify().ok is True


# ------------------------------------------------------------------- repair

def test_repair_removes_a_torn_trailing_fragment(tmp_path):
    log = AuditLog(tmp_path / "a.log")
    for i in range(3):
        log.append("decision", {"n": i})
    with open(log.path, "ab") as fh:
        fh.write(b'{"seq": 4, "ts": "2026-01-01T00:00:0')  # crash mid-write
    assert log.verify().ok is False
    result = log.repair()
    assert result.ok is True
    assert "torn" in result.detail
    assert log.verify().ok is True
    assert [r["seq"] for r in log.records()] == [1, 2, 3]
    # And the log accepts appends again.
    assert log.append("decision", {"n": 4})["seq"] == 4


def test_repair_refuses_a_healthy_log(tmp_path):
    log = AuditLog(tmp_path / "a.log")
    log.append("decision", {"n": 1})
    before = log.path.read_bytes()
    result = log.repair()
    assert result.ok is True
    assert "nothing to repair" in result.detail
    assert log.path.read_bytes() == before


def test_repair_refuses_a_tampered_log(tmp_path):
    """A torn tail on top of an edited history is tampering, not a crash:
    repair removes the fragment but still reports the chain failure."""
    log = AuditLog(tmp_path / "a.log")
    for i in range(3):
        log.append("decision", {"n": i})
    lines = log.path.read_text().splitlines()
    record = json.loads(lines[0])
    record["body"]["n"] = 999
    lines[0] = json.dumps(record)
    lines.append('{"seq": 4, "torn": tru')
    log.path.write_text("\n".join(lines) + "\n")
    result = log.repair()
    assert result.ok is False
    assert "still fails" in result.detail


def test_verify_reports_an_unreadable_line_instead_of_raising(tmp_path):
    log = AuditLog(tmp_path / "a.log")
    log.append("decision", {"n": 1})
    with open(log.path, "ab") as fh:
        fh.write(b"not json at all\n")
    result = log.verify()  # must not raise
    assert result.ok is False
    assert "line 2" in result.detail


def test_decision_records_carry_a_content_summary_not_the_bytes(harness):
    """The log keeps tool/target/mode/size/digest/preview — not a verbatim
    copy of every secret ever written."""
    import hashlib

    token = harness.session_token()
    target = harness.workspace / "priv.txt"
    content = "s3cr3t-" * 40  # 280 chars: over the 200-char preview
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": content}},
        token,
    )
    assert not response.allowed  # 280 bytes > the 64-byte test cap; denied either way
    logged = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    logged_content = logged["body"]["proposal"]["args"]["content"]
    assert isinstance(logged_content, dict)
    assert logged_content["sha256"] == hashlib.sha256(content.encode()).hexdigest()
    assert logged_content["bytes"] == len(content.encode())
    assert logged_content["preview"] == content[:200]
    assert logged_content["truncated"] is True
    assert content not in json.dumps(logged)
    # ...while the digest still binds the exact bytes.
    assert logged["body"]["digest"] == response.ticket.digest


def test_small_content_is_logged_whole_with_its_digest(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(harness.workspace / "tiny.txt"),
         "args": {"content": "hi"}},
        token,
    )
    assert response.allowed
    logged = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    logged_content = logged["body"]["proposal"]["args"]["content"]
    assert logged_content["preview"] == "hi"
    assert logged_content["truncated"] is False
