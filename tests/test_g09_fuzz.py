"""G09: fuzzing — totality over hostile inputs.

Where the property file asserts invariants over valid-ish inputs, this
file throws garbage at every trust boundary and asserts the documented
failure shape: dispatch always returns a response, loaders raise only
their documented error, verifiers report instead of raising. Anything
else — a traceback, a hang, an allow — is a bug.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from conftest import ALLOWED_BIN, make_stub_gate
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from safety_gate.audit import AuditLog, CheckpointError, CheckpointStore
from safety_gate.decision import DenyReason
from safety_gate.escalation import EscalationStore
from safety_gate.normalize import NormalizationError, normalize
from safety_gate.policy import Policy, PolicyError, load_policy
from safety_gate.proposal import ToolProposal

JSON_SCALAR = st.one_of(st.none(), st.booleans(), st.integers(),
                        st.text(max_size=120), st.binary(max_size=60))
HOSTILE_VALUE = st.recursive(
    JSON_SCALAR,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=10,
)

_POLICY_TEMPLATE = """\
version: 1
defaults: {{session_ttl_seconds: 900, escalation_ttl_seconds: 300}}
rules:
  - id: read
    tool: fs.read
    target: {{under: ["{ws}"]}}
    args: {{max_bytes: 4096}}
  - id: write
    tool: fs.write
    target: {{under: ["{ws}"]}}
    args: {{max_bytes: 4096}}
  - id: exec
    tool: shell.exec
    target: {{exact: ["{bin}"]}}
    args: {{max_argv: 8, timeout_seconds: 10}}
"""


def _fresh_gate(tmp: str):
    """A sandbox-free gate in a per-example dir. Fresh keys, policy, and
    state per example: hypothesis reuses arguments, so fixtures would
    accumulate (spent grants, tickets, audit) across examples."""
    tmp_path = Path(tmp)
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.txt").write_text("hello\n")
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        _POLICY_TEMPLATE.format(ws=ws.resolve(), bin=ALLOWED_BIN))
    policy_path.chmod(0o644)
    return make_stub_gate(tmp_path, policy_path, ws.resolve())


# ------------------------------------------------- dispatch totality

@given(HOSTILE_VALUE)
@settings(deadline=None, max_examples=150)
def test_dispatch_never_raises_on_hostile_proposals(raw):
    """Any proposal bytes — mappings or not — produce a response. Allowed
    means the stub ran exactly once; denied means nothing ran."""
    with tempfile.TemporaryDirectory() as tmp:
        gate = _fresh_gate(tmp)
        # Any raise here — including GrantError on the valid token — is a
        # totality bug and fails the test with its traceback.
        response = gate.gate.dispatch(raw, gate.token)
        assert isinstance(response.allowed, bool)
        if response.allowed:
            assert len(gate.stub.ran) == 1
            assert response.ok is True
            assert response.decision is not None
        else:
            assert gate.stub.ran == []
            assert response.ok is None
            assert response.decision is not None


@given(st.one_of(st.text(max_size=2000), st.binary(max_size=500)))
@settings(deadline=None, max_examples=150)
def test_dispatch_never_raises_on_hostile_tokens(token):
    """Any token bytes produce a denial (valid proposals only reach the
    tool with a valid token)."""
    with tempfile.TemporaryDirectory() as tmp:
        gate = _fresh_gate(tmp)
        proposal = {"tool": "fs.read",
                    "target": str(gate.workspace / "notes.txt")}
        if isinstance(token, bytes):
            token = token.decode("utf-8", errors="replace")
        response = gate.gate.dispatch(proposal, token)
        assert response.allowed is False
        assert gate.stub.ran == []
        assert response.decision.reason in (
            DenyReason.INVALID_GRANT.value,
            DenyReason.GRANT_EXPIRED.value,
        )


@given(st.text(max_size=400))
@settings(deadline=None)
def test_jwt_shaped_garbage_is_denied_not_fatal(fragment):
    token = f"eyJ.{fragment}.eyJ.{fragment}.c2ln"
    with tempfile.TemporaryDirectory() as tmp:
        gate = _fresh_gate(tmp)
        proposal = {"tool": "fs.read",
                    "target": str(gate.workspace / "notes.txt")}
        response = gate.gate.dispatch(proposal, token)
        assert response.allowed is False
        assert gate.stub.ran == []


# --------------------------------------------------- loader totality

@given(st.text(max_size=2000))
@settings(deadline=None)
def test_policy_text_is_policy_or_policy_error(content):
    """Any file text loads to a Policy or raises PolicyError — YAML
    errors, permission errors, and codec errors are all wrapped."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.yaml"
        path.write_text(content)
        path.chmod(0o644)
        try:
            result = load_policy(path)
        except PolicyError:
            return
        assert isinstance(result, Policy)


@given(st.binary(max_size=500))
@settings(deadline=None)
def test_policy_bytes_are_policy_error_not_traceback(content):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.yaml"
        path.write_bytes(content)
        path.chmod(0o644)
        try:
            result = load_policy(path)
        except PolicyError:
            return
        assert isinstance(result, Policy)


@given(HOSTILE_VALUE)
@settings(deadline=None)
def test_checkpoint_content_is_checkpoint_error_at_most(value):
    """Any checkpoint file content parses or raises CheckpointError."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "audit.checkpoint"
        if isinstance(value, bytes):
            path.write_bytes(value)
        else:
            try:
                path.write_text(json.dumps(value, default=str))
            except (ValueError, TypeError):
                path.write_text(repr(value))
        store = CheckpointStore(path)
        try:
            result = store.load()
        except CheckpointError:
            return
        assert result is None or hasattr(result, "seq")


# ----------------------------------------------------- log robustness

@given(st.lists(st.dictionaries(st.text(max_size=8), JSON_SCALAR,
                               max_size=3),
               min_size=1, max_size=8),
       st.integers(min_value=0, max_value=8),
       st.binary(max_size=120))
@settings(deadline=None)
def test_garbage_line_reports_never_raises(bodies, at, garbage):
    """A garbage line anywhere: verify() reports broken (never raises),
    records() raises ValueError at most, repair() heals a torn tail and
    reports otherwise — also never raising."""
    # Blank lines are skipped by design, not garbage — but the skip
    # predicate is str.strip (Unicode: FS/GS/RS, NBSP, …) after UTF-8
    # decode, while bytes.strip is ASCII-only. Filter exactly what the
    # reader skips: undecodable bytes stay IN (they must report, not
    # raise, via the UnicodeDecodeError path).
    try:
        _decoded = garbage.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        assume(_decoded.strip())
    # One torn line per run: repair removes a single trailing line, so
    # multi-line garbage needs re-runs — pinned separately below.
    assume(b"\n" not in garbage.strip(b"\n"))
    with tempfile.TemporaryDirectory() as tmp:
        log = AuditLog(Path(tmp) / "audit.log")
        for body in bodies:
            log.append("note", dict(body))
        lines = (Path(tmp) / "audit.log").read_bytes().splitlines(
            keepends=True)
        at = min(at, len(lines))
        # rstripped: a trailing newline in the garbage would push it
        # off-tail behind a blank line, testing a different shape.
        lines.insert(at, garbage.rstrip(b"\n") + b"\n")
        (Path(tmp) / "audit.log").write_bytes(b"".join(lines))

        result = log.verify()
        assert result.ok is False
        # broken_at names a record seq when a record is to blame; for an
        # unreadable line there is no record, and the line number rides
        # in detail instead (verify's documented shape).
        assert result.broken_at is not None or "line " in result.detail

        try:
            list(log.records())
        except ValueError:
            pass  # strict reader: documented, ValueError-only

        try:
            json.loads(garbage)
            tail_parses = True
        except ValueError:
            tail_parses = False
        repaired = log.repair()
        if at == len(lines) - 1 and not tail_parses:
            # Torn tail and only a torn tail: healed, chain verifies.
            assert repaired.ok, repaired.detail
            assert log.verify().ok
        else:
            # Mid-log garbage (untouched) or a parseable-but-invalid tail
            # (tampering, not a torn write — repair must not delete
            # evidence): the log still does not verify.
            assert log.verify().ok is False


def test_repair_never_deletes_a_parseable_line(tmp_path):
    """`{}` parses but is not a record: repair reports nothing-to-do and
    leaves every byte in place — deleting it would destroy evidence of
    tampering to manufacture a clean log."""
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(b"{}\n")
    before = (tmp_path / "audit.log").read_bytes()
    repaired = log.repair()
    assert repaired.ok  # nothing IT can do — the verdict is verify's
    assert "nothing to repair" in repaired.detail
    assert (tmp_path / "audit.log").read_bytes() == before
    assert log.verify().ok is False


@pytest.mark.parametrize("line", [b"0", b"[]", b'"s"', b"null", b"{}"])
def test_parseable_non_record_lines_report_never_raise(tmp_path, line):
    """Valid JSON without record shape (`{}` included — no event/body):
    verify() reports broken (the AttributeError such lines once threw
    is the regression), repair leaves the bytes (evidence, not a torn
    write), viewers skip+count."""
    from safety_gate.dashboard import summarize

    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(line + b"\n")
    before = (tmp_path / "audit.log").read_bytes()

    result = log.verify()
    assert result.ok is False

    repaired = log.repair()
    assert "nothing to repair" in repaired.detail
    assert (tmp_path / "audit.log").read_bytes() == before

    summary = summarize(log)
    assert summary.unreadable_lines == 1
    assert summary.records == 1


def test_pathological_nesting_reports_never_crashes(tmp_path, capsys):
    """`[[[[...` past the parser's stack limit: verify() reports an
    unreadable line (its contract is "never raises on log content"),
    viewers skip+count — RecursionError escapes nowhere."""
    import argparse

    from safety_gate.cli import cmd_audit
    from safety_gate.dashboard import summarize

    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(b"[" * 5000 + b"\n")

    result = log.verify()
    assert result.ok is False
    assert "line 2" in result.detail

    summary = summarize(log)
    assert summary.records == 1
    assert summary.unreadable_lines == 1

    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "audit.log").rename(tmp_path / "state" / "audit.log")
    args = argparse.Namespace(home=str(tmp_path), policy=str(tmp_path / "p"),
                              audit_command="tail", n=20)
    assert cmd_audit(args) == 0
    out = capsys.readouterr()
    assert "1 unreadable line(s)" in out.err


def test_scan_skips_blank_lines_and_missing_files(tmp_path):
    """scan()'s two quiet paths: blank lines (whitespace-only included)
    are skipped with line numbers intact, and a missing file scans as
    empty instead of raising."""
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(b"\n   \n")
    assert [(lineno, rec["body"]) for lineno, rec in log.scan()] == [
        (1, {"n": 1})]

    ghost = AuditLog(tmp_path / "ghost.log")
    (tmp_path / "ghost.log").unlink()  # the constructor creates the file
    assert list(ghost.scan()) == []


def test_torn_multibyte_char_poisons_only_its_line(tmp_path):
    """A crash mid-append can tear a multi-byte char: scan() decodes
    per line, so only that line counts unreadable and records past it
    still tally (text-mode iteration would die at the tear)."""
    from safety_gate.dashboard import summarize

    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"text": "before"})
    log.append("note", {"text": "after"})
    lines = (tmp_path / "audit.log").read_bytes().splitlines(keepends=True)
    lines.insert(1, b'{"torn": "caf' + b"\xff\xfe" + b"\n")
    (tmp_path / "audit.log").write_bytes(b"".join(lines))
    summary = summarize(AuditLog(tmp_path / "audit.log"))
    assert summary.records == 2
    assert summary.unreadable_lines == 1


JSON_VALUE = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(),
              st.floats(allow_nan=False, allow_infinity=False),
              st.text(max_size=24)),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=12,
)
EVENT_NAMES = st.sampled_from(["decision", "execution", "escalation",
                               "session", "rotation", "checkpoint", "note"])


@given(event=EVENT_NAMES, body=JSON_VALUE)
@settings(deadline=None, max_examples=120)
def test_viewers_agree_over_arbitrary_bodies(event, body):
    """Writer-shaped top level, arbitrary JSON body: summarize() and
    tail never raise, and tail's verdict agrees with the dashboard's —
    the skip is the predicate's decision, not each viewer's guess."""
    import argparse
    import io
    import re
    from contextlib import redirect_stderr, redirect_stdout

    from safety_gate.cli import cmd_audit
    from safety_gate.dashboard import render_html, render_text, summarize

    # The hostile line carries a fixed seq/ts marker the test greps for;
    # exclude bodies that could forge it.
    assume("2026-08-02T15:04:05Z" not in json.dumps(body))
    with tempfile.TemporaryDirectory() as tmp:
        log = AuditLog(Path(tmp) / "audit.log")
        log.append("note", {"n": 1})
        line = {"seq": 2, "ts": "2026-08-02T15:04:05Z", "event": event,
                "prev": "p", "body": body, "hash": "h"}
        with open(Path(tmp) / "audit.log", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")

        summary = summarize(AuditLog(Path(tmp) / "audit.log"))
        assert render_html(summary)
        assert render_text(summary)
        counted = isinstance(body, dict)
        assert summary.records == (2 if counted else 1)
        assert summary.unreadable_lines == (0 if counted else 1)

        (Path(tmp) / "state").mkdir(exist_ok=True)
        (Path(tmp) / "audit.log").rename(Path(tmp) / "state" / "audit.log")
        args = argparse.Namespace(home=tmp, policy=str(Path(tmp) / "p"),
                                  audit_command="tail", n=20)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            assert cmd_audit(args) == 0
        skipped = re.search(r"(\d+) unreadable line\(s\)", stderr.getvalue())
        assert (int(skipped.group(1)) if skipped else 0) == (
            summary.unreadable_lines)
        assert ("   2  2026-08-02T15:04:05Z" in stdout.getvalue()) is counted


@given(line=JSON_VALUE)
@settings(deadline=None, max_examples=120)
def test_viewers_agree_over_arbitrary_lines(line):
    """A whole arbitrary JSON value as a log line: no viewer raises,
    and both viewers agree with the shared predicate on whether the
    line is a record."""
    import argparse
    import io
    import re
    from contextlib import redirect_stderr, redirect_stdout

    from safety_gate.audit import is_viewable_record
    from safety_gate.cli import cmd_audit
    from safety_gate.dashboard import render_html, render_text, summarize

    with tempfile.TemporaryDirectory() as tmp:
        log = AuditLog(Path(tmp) / "audit.log")
        log.append("note", {"n": 1})
        with open(Path(tmp) / "audit.log", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")

        summary = summarize(AuditLog(Path(tmp) / "audit.log"))
        assert render_html(summary)
        assert render_text(summary)
        counted = is_viewable_record(line)
        assert summary.records == (2 if counted else 1)
        assert summary.records + summary.unreadable_lines == 2

        (Path(tmp) / "state").mkdir(exist_ok=True)
        (Path(tmp) / "audit.log").rename(Path(tmp) / "state" / "audit.log")
        args = argparse.Namespace(home=tmp, policy=str(Path(tmp) / "p"),
                                  audit_command="tail", n=20)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            assert cmd_audit(args) == 0
        skipped = re.search(r"(\d+) unreadable line\(s\)", stderr.getvalue())
        assert (int(skipped.group(1)) if skipped else 0) == (
            summary.unreadable_lines)


def test_carriage_return_garbage_heals_like_any_torn_tail(tmp_path):
    """repair() splits lines exactly like verify() reads them (\\n only):
    \\r inside garbage is content, not a fragment boundary — one run
    heals, and good records survive byte-identical."""
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    before = (tmp_path / "audit.log").read_bytes()
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(b"\x00\r\t\n")
    assert log.verify().ok is False
    repaired = log.repair()
    assert repaired.ok, repaired.detail
    assert log.verify().ok
    assert (tmp_path / "audit.log").read_bytes() == before


def test_multi_line_torn_tail_heals_by_repeated_repair(tmp_path):
    """Two torn lines need two runs: each removes one trailing line and
    reports the remainder honestly; re-running converges."""
    log = AuditLog(tmp_path / "audit.log")
    log.append("note", {"n": 1})
    with open(tmp_path / "audit.log", "ab") as fh:
        fh.write(b"\x00garbage\n\xffmore\n")
    first = log.repair()
    assert first.ok is False
    assert "remaining chain still fails" in first.detail
    assert log.verify().ok is False
    second = log.repair()
    assert second.ok, second.detail
    assert log.verify().ok
    assert [r["seq"] for r in log.records()] == [1]


# -------------------------------------------------- ticket robustness

@given(st.binary(max_size=200))
@settings(deadline=None)
def test_garbage_ticket_files_are_skipped_not_fatal(content):
    from safety_gate.escalation import Ticket

    with tempfile.TemporaryDirectory() as tmp:
        store = EscalationStore(Path(tmp) / "escalations")
        (Path(tmp) / "escalations" / "esc-deadbeef.json").write_bytes(content)
        (Path(tmp) / "escalations" / "not-a-ticket.txt").write_bytes(b"x")
        listed = store.list()  # never raises
        try:
            expected = Ticket.from_dict(json.loads(content))
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            expected = None
        ids = [t.ticket_id for t in listed]
        assert ("esc-deadbeef" in ids) == (expected is not None)
        loaded = store.load("esc-deadbeef")  # never raises either
        assert (loaded is None) == (expected is None)


YAML_SAFE = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(),
              st.text(max_size=40)),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=10,
)


@given(YAML_SAFE)
@settings(deadline=None)
def test_structured_policy_documents_are_policy_or_policy_error(value):
    """Valid YAML of hostile SHAPE (wrong types, unknown keys, bad rules):
    a Policy or a PolicyError, exercising the rule/target parsers."""
    import yaml

    try:
        text = yaml.safe_dump(value, default_flow_style=False)
    except yaml.YAMLError:
        assume(False)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.yaml"
        path.write_text(text)
        path.chmod(0o644)
        try:
            result = load_policy(path)
        except PolicyError:
            return
        assert isinstance(result, Policy)


def test_ticket_id_traversal_is_value_error_not_escape(tmp_path):
    store = EscalationStore(tmp_path / "escalations")
    with pytest.raises(ValueError, match="illegal ticket id"):
        store.load("../keys")
    with pytest.raises(ValueError, match="illegal ticket id"):
        store.load("a/b")


# ------------------------------------------------ normalize totality

NUL_TEXT = st.text(alphabet="ab/\x00\né", max_size=60)


@given(st.sampled_from(["fs.read", "fs.write", "shell.exec", "nope", ""]),
       NUL_TEXT,
       st.dictionaries(st.text(max_size=10), HOSTILE_VALUE, max_size=3))
@settings(deadline=None)
def test_normalize_hostile_proposals_raise_documented_errors(tool, target, args):
    """NUL bytes, /dev nodes, overlong strings, hostile arg shapes: only
    ValueError (unparseable) or NormalizationError (rejected) escape."""
    try:
        proposal = ToolProposal.from_dict(
            {"tool": tool, "target": target, "args": dict(args)})
    except ValueError:
        return
    try:
        result = normalize(proposal)
    except NormalizationError:
        return
    if tool in ("fs.read", "fs.write", "shell.exec"):
        assert Path(result.target).is_absolute()
        assert "\x00" not in result.target
    else:
        # Unknown tools pass through verbatim BY DESIGN (documented in
        # normalize: the PDP rejects them by name with a reason code).
        # End-to-end safety of that passthrough is proven by the
        # dispatch-totality tests above, not here.
        assert result is proposal


@given(st.text(max_size=80),
       st.lists(st.text(max_size=40), max_size=5),
       st.one_of(st.none(), st.text(max_size=80)))
@settings(deadline=None)
def test_normalize_shell_args_totality(target, argv, cwd):
    """Hostile shell operands: an absolute pinned binary plus argv/cwd, or
    NormalizationError. Pinning failures, NUL bytes, and non-executables
    all land in the documented error."""
    args: dict = {"argv": [target, *argv]}
    if cwd is not None:
        args["cwd"] = cwd
    try:
        proposal = ToolProposal.from_dict(
            {"tool": "shell.exec", "target": target, "args": args})
    except ValueError:
        return
    try:
        result = normalize(proposal)
    except NormalizationError:
        return
    assert Path(result.target).is_absolute()
    assert "\x00" not in result.target
    assert result.args["argv"][0] == result.target


def test_normalize_shell_pins_a_real_binary():
    """Control: the fuzzer above can succeed — a genuine binary with
    genuine argv normalizes to itself."""
    from conftest import SHELL_BIN

    result = normalize(ToolProposal(
        "shell.exec", SHELL_BIN, {"argv": [SHELL_BIN, "-c", "true"]}))
    assert result.args["argv"][0] == result.target == SHELL_BIN
