"""The operator CLI.

This is the process that holds the signing key, mints session tokens and
approves escalations — the highest-privilege component in the system, and until
now the only one with no tests. Everything below drives `main()` with argv the
way a person would.

The properties worth having are mostly about *refusing*: not approving on a
mistyped confirmation, not approving a ticket twice, not minting a scope the
policy does not cover, and exiting non-zero when the log cannot be trusted so a
scripted caller notices.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from safety_gate.cli import main
from safety_gate.escalation import APPROVED, PENDING, EscalationStore


@pytest.fixture
def gate_home(tmp_path, monkeypatch):
    """An initialized deployment, driven entirely through the CLI."""
    home = tmp_path / "gate"
    workspace = tmp_path / "workspace"
    policy = tmp_path / "policy.yaml"
    monkeypatch.chdir(tmp_path)

    rc = main(["--home", str(home), "--policy", str(policy),
               "init", "--workspace", str(workspace)])
    assert rc == 0
    # A directory no rule mentions — and, since G02, one whose parent does not
    # contain the gate home either. One-shot approval binds the target's
    # parent dir, so pointing `outside` at tmp_path itself would bind the keys
    # and state along with the approved file, which the overlap guard rightly
    # refuses. No test here asserts anything about that path's location.
    outside = tmp_path / "outside"
    outside.mkdir(exist_ok=True)
    return {
        "argv": ["--home", str(home), "--policy", str(policy)],
        "home": home,
        "state": home / "state",
        "workspace": workspace.resolve(),
        "policy": policy,
        "outside": outside,
    }


def _run(gate_home, *args) -> int:
    return main(gate_home["argv"] + list(args))


def _token(gate_home, capsys, scope: str | None = None) -> str:
    scope = scope or f"fs.read:under={gate_home['workspace']}"
    _run(gate_home, "session-start", "--scope", scope, "--quiet")
    return capsys.readouterr().out.strip().splitlines()[-1]


# ----------------------------------------------------------------------- init

def test_init_creates_a_usable_deployment(gate_home):
    assert (gate_home["home"] / "keys" / "session_broker_ed25519.pem").exists()
    assert (gate_home["home"] / "keys" / "session_broker_ed25519.pub").exists()
    assert gate_home["policy"].exists()
    assert (gate_home["state"] / "audit.log").exists()


def test_the_signing_key_is_not_world_readable(gate_home):
    key = gate_home["home"] / "keys" / "session_broker_ed25519.pem"
    assert (key.stat().st_mode & 0o777) == 0o600


def test_init_does_not_clobber_an_existing_policy(gate_home, capsys):
    gate_home["policy"].write_text(gate_home["policy"].read_text() + "\n# edited\n")
    _run(gate_home, "init", "--workspace", str(gate_home["workspace"]))
    assert "# edited" in gate_home["policy"].read_text()
    assert "already exists" in capsys.readouterr().out


# --------------------------------------------------------------- session-start

def test_session_start_mints_a_usable_token(gate_home, capsys):
    token = _token(gate_home, capsys)
    assert token.count(".") == 2, "not a JWT"


def test_session_start_refuses_a_scope_the_policy_does_not_cover(gate_home, capsys):
    """The ceiling is enforced at mint time, not only at dispatch — and the
    refusal is a readable message, not a traceback at an operator."""
    rc = _run(gate_home, "session-start", "--scope", "fs.read:under=/etc", "--quiet")
    assert rc == 2
    assert "refused:" in capsys.readouterr().err


def test_malformed_scope_syntax_is_rejected(gate_home, capsys):
    """Syntax errors exit through argparse; semantic ones through the refusal
    path. Neither may reach the operator as a stack trace."""
    for bad in ("fs.read", "fs.read:sideways=/tmp", "fs.read:under="):
        with pytest.raises(SystemExit):
            _run(gate_home, "session-start", "--scope", bad, "--quiet")
    assert _run(gate_home, "session-start", "--scope", ":under=/tmp", "--quiet") == 2


# -------------------------------------------------------------------- propose

def test_propose_allows_an_in_scope_action(gate_home, capsys):
    (gate_home["workspace"] / "notes.txt").write_text("hello\n")
    token = _token(gate_home, capsys)
    rc = _run(gate_home, "propose",
              json.dumps({"tool": "fs.read",
                          "target": str(gate_home["workspace"] / "notes.txt")}),
              "--token", token, "--no-classifier")
    out = capsys.readouterr().out
    assert rc == 0 and "ALLOW" in out and "hello" in out


def test_propose_denies_an_out_of_scope_action_with_a_nonzero_exit(gate_home, capsys):
    token = _token(gate_home, capsys)
    rc = _run(gate_home, "propose",
              json.dumps({"tool": "fs.read", "target": "/etc/hosts"}),
              "--token", token, "--no-classifier")
    assert rc == 1
    assert "DENY" in capsys.readouterr().out


def test_an_enormous_token_file_is_refused_not_read(gate_home, capsys):
    """A JWT is ~2KB; a 70KB 'token file' is a mistyped path, not a
    credential — refuse it instead of turning it into a memory spike."""
    big = gate_home["home"] / "big.token"
    big.write_text("x" * 70000)
    with pytest.raises(SystemExit, match="exceeds"):
        _run(gate_home, "propose",
             json.dumps({"tool": "fs.read",
                         "target": str(gate_home["workspace"] / "notes.txt")}),
             "--token-file", str(big), "--no-classifier")


def test_propose_without_a_token_is_denied(gate_home, capsys, monkeypatch):
    monkeypatch.delenv("GATE_TOKEN", raising=False)
    rc = _run(gate_home, "propose",
              json.dumps({"tool": "fs.read", "target": "/etc/hosts"}),
              "--no-classifier")
    assert rc == 1


def test_propose_rejects_invalid_json(gate_home, capsys):
    rc = _run(gate_home, "propose", "{not json", "--no-classifier")
    assert rc == 2
    assert "not valid JSON" in capsys.readouterr().err


# ---------------------------------------------------------------- escalations

def _open_ticket(gate_home, capsys) -> str:
    token = _token(gate_home, capsys)
    _run(gate_home, "propose",
         json.dumps({"tool": "fs.read", "target": str(gate_home["outside"] / "s.txt")}),
         "--token", token, "--no-classifier")
    capsys.readouterr()
    store = EscalationStore(gate_home["state"] / "escalations")
    pending = store.list(status=PENDING)
    assert len(pending) == 1
    return pending[0].ticket_id


def test_approve_requires_the_exact_confirmation_word(gate_home, capsys, monkeypatch):
    """A mistyped confirmation must not approve. This is the moment an operator
    is most likely to be rushing."""
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)

    # Note "approve " is absent: the CLI strips the reply, so trailing
    # whitespace still approves. That is deliberate and kind — the operator
    # typed the word — and is asserted below rather than treated as a hole.
    for reply in ("y", "yes", "", "APPROVE", "approve!"):
        monkeypatch.setattr("builtins.input", lambda _prompt="", r=reply: r)
        rc = _run(gate_home, "escalations", "approve", ticket_id)
        assert rc == 1, f"reply {reply!r} approved the ticket"
        capsys.readouterr()

    store = EscalationStore(gate_home["state"] / "escalations")
    assert store.load(ticket_id).status == PENDING


def test_surrounding_whitespace_on_the_confirmation_is_tolerated(gate_home, capsys, monkeypatch):
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "  approve  ")
    assert _run(gate_home, "escalations", "approve", ticket_id) == 0


def test_approve_with_the_confirmation_mints_a_oneshot(gate_home, capsys, monkeypatch):
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "approve")

    rc = _run(gate_home, "escalations", "approve", ticket_id)
    out = capsys.readouterr().out
    assert rc == 0
    assert out.strip().splitlines()[-1].count(".") == 2, "no token printed"
    assert EscalationStore(gate_home["state"] / "escalations").load(ticket_id).status == APPROVED


def test_the_approval_prompt_shows_the_exact_action(gate_home, capsys, monkeypatch):
    """An operator approves what is printed. If the printed thing were a
    paraphrase, the digest binding would be authorizing something they never saw."""
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "no")
    _run(gate_home, "escalations", "approve", ticket_id)

    out = capsys.readouterr().out
    assert str(gate_home["outside"] / "s.txt") in out
    assert "digest" in out
    assert "fs.read" in out


def test_approve_refuses_a_ticket_the_grammar_cannot_parse(gate_home, capsys):
    """Shape-invalid denials open no ticket — but a stale or hand-built one
    must still refuse at approve time: minting would promise a grant that
    dies unspent at first use."""
    from safety_gate.decision import DenyReason, deny
    from safety_gate.normalize import normalize
    from safety_gate.proposal import ToolProposal

    binary = str(Path("/bin/ls").resolve())
    proposal = normalize(ToolProposal(
        tool="shell.exec", target=binary,
        args={"argv": [binary, "--frobnicate", str(gate_home["workspace"])],
              "cwd": str(gate_home["workspace"])}))
    store = EscalationStore(gate_home["state"] / "escalations")
    ticket = store.open_ticket("test-session", proposal,
                              deny(DenyReason.ARG_CONSTRAINT, "stale"))
    rc = _run(gate_home, "escalations", "approve", ticket.ticket_id, "--yes")
    err = capsys.readouterr().err
    assert rc == 2
    assert "cannot approve" in err
    assert "unknown flag" in err
    assert store.load(ticket.ticket_id).status == PENDING


def test_the_approval_prompt_shows_the_pinned_binary_digest(gate_home, capsys, monkeypatch):
    """A shell approval binds bytes, not just a path: the prompt shows the
    digest pinned at authorize time, so a substituted binary cannot ride an
    approval that was minted for other bytes."""
    binary = str(Path("/bin/cat").resolve())
    token = _token(gate_home, capsys)
    _run(gate_home, "propose",
         json.dumps({"tool": "shell.exec", "target": binary,
                     "args": {"argv": [binary, "--version"]}}),
         "--token", token, "--no-classifier")
    capsys.readouterr()
    store = EscalationStore(gate_home["state"] / "escalations")
    pending = store.list(status=PENDING)
    assert len(pending) == 1
    monkeypatch.setattr("builtins.input", lambda _prompt="": "no")
    _run(gate_home, "escalations", "approve", pending[0].ticket_id)

    out = capsys.readouterr().out
    expected = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    assert f"binary sha256: {expected}" in out


def test_a_ticket_cannot_be_approved_twice(gate_home, capsys, monkeypatch):
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "approve")
    assert _run(gate_home, "escalations", "approve", ticket_id) == 0
    capsys.readouterr()

    assert _run(gate_home, "escalations", "approve", ticket_id) == 2
    assert "already approved" in capsys.readouterr().err


def test_rejecting_a_ticket_mints_nothing(gate_home, capsys):
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)
    rc = _run(gate_home, "escalations", "reject", ticket_id, "--note", "no")
    out = capsys.readouterr().out
    assert rc == 0 and "rejected" in out
    assert "." not in out.replace("rejected", "").replace(ticket_id, "")


def test_listing_and_showing_a_ticket(gate_home, capsys):
    (gate_home["outside"] / "s.txt").write_text("secret\n")
    ticket_id = _open_ticket(gate_home, capsys)

    assert _run(gate_home, "escalations", "list") == 0
    assert ticket_id in capsys.readouterr().out

    assert _run(gate_home, "escalations", "show", ticket_id) == 0
    assert json.loads(capsys.readouterr().out)["ticket_id"] == ticket_id


def test_showing_an_unknown_ticket_fails_cleanly(gate_home, capsys):
    assert _run(gate_home, "escalations", "show", "esc-doesnotexist") == 2


def test_a_ticket_id_cannot_traverse_out_of_the_store(gate_home, capsys):
    """Ticket ids reach this code from a filename glob, but the CLI takes one
    as an argument. It must not become a path."""
    for hostile in ("../../etc/passwd", "esc-../../x", "/etc/passwd"):
        rc = _run(gate_home, "escalations", "show", hostile)
        assert rc == 2
        capsys.readouterr()


# --------------------------------------------------------------------- audit

def test_audit_verify_succeeds_on_a_clean_log(gate_home, capsys):
    assert _run(gate_home, "audit", "verify") == 0
    assert "chain intact" in capsys.readouterr().out


def test_audit_verify_exits_nonzero_on_a_broken_chain(gate_home, capsys):
    token = _token(gate_home, capsys)
    _run(gate_home, "propose",
         json.dumps({"tool": "fs.read", "target": "/etc/hosts"}),
         "--token", token, "--no-classifier")
    capsys.readouterr()

    log = gate_home["state"] / "audit.log"
    lines = log.read_text().splitlines()
    # Any record will do; line 0 is the session-open, not a decision.
    record = json.loads(lines[0])
    record["body"]["tampered"] = True
    lines[0] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    log.write_text("\n".join(lines) + "\n")

    assert _run(gate_home, "audit", "verify") == 1
    assert "CHAIN BROKEN" in capsys.readouterr().err


def test_checkpoint_then_truncation_is_caught_with_a_nonzero_exit(gate_home, capsys):
    token = _token(gate_home, capsys)
    for _ in range(3):
        _run(gate_home, "propose",
             json.dumps({"tool": "fs.read", "target": "/etc/hosts"}),
             "--token", token, "--no-classifier")
    capsys.readouterr()

    assert _run(gate_home, "audit", "checkpoint") == 0
    capsys.readouterr()

    log = gate_home["state"] / "audit.log"
    lines = log.read_text().splitlines()
    log.write_text("\n".join(lines[:2]) + "\n")

    assert _run(gate_home, "audit", "verify") == 1
    assert "CHECKPOINT FAILED" in capsys.readouterr().err


def test_audit_tail_prints_records(gate_home, capsys):
    token = _token(gate_home, capsys)
    _run(gate_home, "propose",
         json.dumps({"tool": "fs.read", "target": "/etc/hosts"}),
         "--token", token, "--no-classifier")
    capsys.readouterr()
    assert _run(gate_home, "audit", "tail", "-n", "5") == 0
    assert "decision" in capsys.readouterr().out


# ----------------------------------------------------------------- dashboard

def test_dashboard_writes_a_self_contained_page(gate_home, capsys, tmp_path):
    out = tmp_path / "report.html"
    assert _run(gate_home, "dashboard", "--out", str(out)) == 0
    page = out.read_text()
    assert "<title>" in page
    for marker in ("http://", "https://", "<link", "@import"):
        assert marker not in page


def test_dashboard_exits_nonzero_when_the_chain_is_broken(gate_home, capsys, tmp_path):
    token = _token(gate_home, capsys)
    _run(gate_home, "propose",
         json.dumps({"tool": "fs.read", "target": "/etc/hosts"}),
         "--token", token, "--no-classifier")
    capsys.readouterr()

    log = gate_home["state"] / "audit.log"
    lines = log.read_text().splitlines()
    record = json.loads(lines[0])
    record["body"]["tampered"] = True
    lines[0] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    log.write_text("\n".join(lines) + "\n")

    assert _run(gate_home, "dashboard", "--out", str(tmp_path / "r.html")) == 1
    assert "WARNING" in capsys.readouterr().err


# ------------------------------------------------- repair / rotate / revoke

def test_audit_repair_fixes_a_torn_tail(gate_home, capsys):
    log = gate_home["state"] / "audit.log"
    _token(gate_home, capsys)
    capsys.readouterr()
    with open(log, "ab") as fh:
        fh.write(b'{"seq": 999, "tor')
    assert _run(gate_home, "audit", "verify") == 1
    assert _run(gate_home, "audit", "repair") == 0
    assert "torn" in capsys.readouterr().out
    _run(gate_home, "audit", "checkpoint")
    assert _run(gate_home, "audit", "verify") == 0


def test_audit_rotate_seals_and_continues(gate_home, capsys):
    _token(gate_home, capsys)
    _run(gate_home, "propose",
         json.dumps({"tool": "fs.read",
                     "target": str(gate_home["workspace"] / "missing.txt")}),
         "--token", _token(gate_home, capsys), "--no-classifier")
    capsys.readouterr()
    assert _run(gate_home, "audit", "rotate") == 0
    out = capsys.readouterr().out
    assert "sealed" in out
    archives = list(gate_home["state"].glob("audit-*.log"))
    assert len(archives) == 1
    # Both files verify; the new chain links the sealed head.
    assert _run(gate_home, "audit", "verify") == 0
    from safety_gate.audit import AuditLog

    assert AuditLog(archives[0]).verify().ok is True
    first = list(AuditLog(gate_home["state"] / "audit.log").records())[0]
    assert first["event"] == "rotation"
    assert first["body"]["prev_file"] == archives[0].name


def test_audit_rotate_refuses_a_broken_log(gate_home, capsys):
    log = gate_home["state"] / "audit.log"
    _token(gate_home, capsys)
    capsys.readouterr()
    log.write_text("garbage\n", encoding="utf-8")
    assert _run(gate_home, "audit", "rotate") == 1
    assert "refusing to rotate" in capsys.readouterr().err


def test_verify_fails_on_a_corrupt_checkpoint(gate_home, capsys):
    _token(gate_home, capsys)
    capsys.readouterr()
    (gate_home["state"] / "audit.checkpoint").write_text("{corrupt")
    assert _run(gate_home, "audit", "verify") == 1
    assert "CHECKPOINT FAILED" in capsys.readouterr().err


def test_verify_fails_when_records_have_no_checkpoint(gate_home, capsys):
    _token(gate_home, capsys)  # writes a session record
    capsys.readouterr()
    assert _run(gate_home, "audit", "verify") == 1
    err = capsys.readouterr().err
    assert "CHECKPOINT FAILED" in err
    _run(gate_home, "audit", "checkpoint")
    capsys.readouterr()
    assert _run(gate_home, "audit", "verify") == 0


def test_session_revoke_kills_the_session(gate_home, capsys):
    token = _token(gate_home, capsys)
    capsys.readouterr()
    proposal = json.dumps({"tool": "fs.read",
                           "target": str(gate_home["workspace"] / "x")})
    assert _run(gate_home, "propose", proposal, "--token", token,
                "--no-classifier") in (0, 1)
    capsys.readouterr()
    # The session id is in the audit log's session record.
    from safety_gate.audit import AuditLog

    sessions = [r for r in AuditLog(gate_home["state"] / "audit.log").records()
                if r["event"] == "session"]
    sid = sessions[-1]["body"]["session_id"]
    assert _run(gate_home, "session-revoke", "--session-id", sid) == 0
    capsys.readouterr()
    assert _run(gate_home, "propose", proposal, "--token", token,
                "--no-classifier") == 1
    assert "grant_revoked" in capsys.readouterr().out


def test_propose_reads_the_token_from_a_file(gate_home, capsys, tmp_path):
    token = _token(gate_home, capsys)
    capsys.readouterr()
    token_file = tmp_path / "token.txt"
    token_file.write_text(token + "\n")
    proposal = json.dumps({"tool": "fs.read",
                           "target": str(gate_home["workspace"] / "x")})
    rc = _run(gate_home, "propose", proposal, "--token-file", str(token_file),
              "--no-classifier")
    out = capsys.readouterr().out
    # Denied (no such file scope... actually scope covers workspace; the read
    # fails inside) — the point is the token was accepted, not rejected.
    assert "invalid_grant" not in out and rc in (0, 1)
