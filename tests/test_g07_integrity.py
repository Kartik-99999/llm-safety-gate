"""G07: audit and token integrity.

C1 — rollback: a restored older checkpoint file alarms; the
append-then-save crash window fails closed and heals on re-run; forged
attestation records are rejected, malformed ones skipped.
C2 — durability: every durable write path reaches os.fsync (a wiring
guard — true power-loss tolerance needs fault injection, not this suite).
C3 — recheck: a revocation landing between authorization and execution
denies, writes a second decision record, and never runs the tool.
C4 — rotation: the CLI ceremony re-seals cleanly, refuses broken state
without touching keys, kills old tokens, and works on unloadable keys.
C5 — redaction: known-secret shapes never reach the log; tickets stay
byte-exact for operator review.
C6 — split: authorized-but-failed (ok=False) is distinct from denied
(ok=None), through the response object and the CLI exit code.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from safety_gate.audit import (
    EVENT_CHECKPOINT,
    EVENT_DECISION,
    EVENT_EXECUTION,
    EVENT_KEY_ROTATION,
    AuditLog,
    CheckpointStore,
    attest_head,
    verify_checkpoint,
)
from safety_gate.budgets import SessionBudget
from safety_gate.cli import main
from safety_gate.decision import DenyReason, deny
from safety_gate.escalation import EscalationStore
from safety_gate.isolation import IsolationError, TrustedPaths
from safety_gate.keys import ensure_keypair, load_private_key, load_public_key
from safety_gate.normalize import normalize
from safety_gate.pep import PolicyEnforcementPoint
from safety_gate.policy import TargetMatcher, load_policy
from safety_gate.proposal import ToolProposal
from safety_gate.redact import REDACTED, redact_text
from safety_gate.tokens import (
    RevocationList,
    ScopeEntry,
    SpendLedger,
    mint_session_token,
)
from safety_gate.tools import ToolResult

JWT = ("eyJhbGciOiJFZERTQSJ9.eyJzZXNzaW9uX2lkIjoiczEifQ."
       "c2lnbmF0dXJlLWZha2UtMTIz")
PEM_PRIVATE = ("-----BEGIN PRIVATE KEY-----\nZmFrZS1rZXktYnl0ZXM=\n"
               "-----END PRIVATE KEY-----")
PEM_PUBLIC = ("-----BEGIN PUBLIC KEY-----\nZnVrZS1wdWItYnl0ZXM=\n"
              "-----END PUBLIC KEY-----")


# ------------------------------------------------------------------ helpers

class _StubSandbox:
    name = "stub"

    def for_action(self, proposal, clamp_to=None):
        return self


class _StubExecutor:
    """A tool that returns what it is told. Records every run."""

    def __init__(self, result: ToolResult):
        self.sandbox = _StubSandbox()
        self.result = result
        self.ran: list = []

    def run(self, proposal, obligations, sandbox=None):
        self.ran.append(proposal)
        return self.result


class _MidFlightRevocation:
    """Clean at dispatch time, revoked before the tool runs."""

    def __init__(self):
        self.calls = 0

    def revoked(self, session_id, jti):
        self.calls += 1
        return self.calls >= 2


def _pep(tmp_path, policy_path, workspace, executor, revocations):
    """A PEP with a stub tool: authorization is real, execution is scripted.

    No sandbox backend is needed, so nothing here can skip.
    """
    key_dir = tmp_path / "keys"
    state = tmp_path / "state"
    ensure_keypair(key_dir)
    policy = load_policy(policy_path)
    gate = PolicyEnforcementPoint(
        policy=policy,
        public_key=load_public_key(key_dir),
        audit_log=AuditLog(state / "audit.log"),
        spend_ledger=SpendLedger(state / "spent-grants"),
        escalations=EscalationStore(state / "escalations"),
        executor=executor,
        revocations=revocations,
        budget=None,
        trusted=TrustedPaths(key_dir, state, policy_path),
    )
    token, _ = mint_session_token(
        policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(workspace,)))],
        load_private_key(key_dir),
    )
    return gate, token, state


def _decisions(state):
    log = AuditLog(state / "audit.log")
    return [r for r in log.records() if r["event"] == EVENT_DECISION]


@pytest.fixture
def cli_home(tmp_path, monkeypatch):
    """An initialized deployment, driven through main() like test_cli's."""
    home = tmp_path / "gate"
    workspace = tmp_path / "workspace"
    policy = tmp_path / "policy.yaml"
    monkeypatch.chdir(tmp_path)
    rc = main(["--home", str(home), "--policy", str(policy),
               "init", "--workspace", str(workspace)])
    assert rc == 0
    return {
        "argv": ["--home", str(home), "--policy", str(policy)],
        "home": home,
        "state": home / "state",
        "keys": home / "keys",
        "workspace": workspace.resolve(),
        "policy": policy,
    }


def _run(cli_home, *args) -> int:
    return main(cli_home["argv"] + list(args))


def _cli_token(cli_home, capsys) -> str:
    _run(cli_home, "session-start", "--scope",
          f"fs.read:under={cli_home['workspace']}", "--quiet")
    return capsys.readouterr().out.strip().splitlines()[-1]


@pytest.fixture
def fsync_calls(monkeypatch):
    calls: list = []
    monkeypatch.setattr(os, "fsync", lambda fd: calls.append(fd))
    return calls


# ------------------------------------------------------------- C1 rollback

def _log_with_keys(tmp_path):
    key_dir = tmp_path / "keys"
    state = tmp_path / "state"
    ensure_keypair(key_dir)
    return (AuditLog(state / "audit.log"),
            CheckpointStore(state / "audit.checkpoint"),
            load_private_key(key_dir), load_public_key(key_dir))


def test_restoring_an_older_checkpoint_file_alarms(tmp_path):
    """The rollback bind: file and log are checked against each other, so a
    valid-but-stale checkpoint file over a longer log fails, naming rollback."""
    log, store, priv, pub = _log_with_keys(tmp_path)
    log.append("note", {"n": 1})
    log.append("note", {"n": 2})
    store.save(attest_head(log, priv))
    old_file = store.path.read_bytes()
    log.append("note", {"n": 3})
    store.save(attest_head(log, priv))
    assert verify_checkpoint(log, store.load(), pub).ok

    store.path.write_bytes(old_file)  # the attack: rewind the file, not the log
    result = verify_checkpoint(log, store.load(), pub)
    assert not result.ok
    assert "rolled back" in result.detail


def test_crash_between_attestation_record_and_file_fails_closed_then_heals(tmp_path):
    """attest_head appends the record; the caller saves the file. A crash in
    between must alarm (stale file vs fresh attestation), and the next
    checkpoint re-run must clear it — never a silent pass, never stuck."""
    log, store, priv, pub = _log_with_keys(tmp_path)
    log.append("note", {"n": 1})
    store.save(attest_head(log, priv))
    log.append("note", {"n": 2})

    attest_head(log, priv)  # the record lands; the file is never saved
    stuck = verify_checkpoint(log, store.load(), pub)
    assert not stuck.ok
    assert "rolled back" in stuck.detail

    store.save(attest_head(log, priv))  # operator re-runs the checkpoint
    assert verify_checkpoint(log, store.load(), pub).ok


def test_forged_attestation_record_is_rejected_not_trusted(tmp_path):
    """An appended attestation@999 with a bad signature must fail as forgery:
    trusting it would turn every verify into a false alarm, ignoring it
    would blind the bind."""
    log, store, priv, pub = _log_with_keys(tmp_path)
    log.append("note", {"n": 1})
    store.save(attest_head(log, priv))

    log.append(EVENT_CHECKPOINT, {"checkpoint": {
        "seq": 9999, "hash": "ab" * 32, "signed_at": 1,
        "signature": "00" * 128}})
    result = verify_checkpoint(log, store.load(), pub)
    assert not result.ok
    assert "was forged" in result.detail


def test_malformed_attestation_records_are_skipped(tmp_path):
    """A checkpoint record that does not parse is not an attestation at all:
    verify must stay green on the real one."""
    log, store, priv, pub = _log_with_keys(tmp_path)
    log.append("note", {"n": 1})
    store.save(attest_head(log, priv))
    log.append(EVENT_CHECKPOINT, {"checkpoint": {"seq": "not-a-number"}})
    log.append(EVENT_CHECKPOINT, {"no-checkpoint-here": True})
    assert verify_checkpoint(log, store.load(), pub).ok


# ------------------------------------------------------------ C2 durability

def test_audit_append_fsyncs(tmp_path, fsync_calls):
    AuditLog(tmp_path / "audit.log").append("note", {"n": 1})
    assert len(fsync_calls) >= 1


def test_spend_ledger_fsyncs(tmp_path, fsync_calls):
    assert SpendLedger(tmp_path / "spent").try_spend("jti-1") is True
    assert len(fsync_calls) >= 1


def test_session_revocation_fsyncs(tmp_path, fsync_calls):
    RevocationList(tmp_path / "revoked").revoke_session("session-1")
    assert len(fsync_calls) >= 1


def test_grant_revocation_fsyncs(tmp_path, fsync_calls):
    RevocationList(tmp_path / "revoked").revoke_grant("jti-1")
    assert len(fsync_calls) >= 1


def test_ticket_save_fsyncs(tmp_path, fsync_calls):
    proposal = normalize(ToolProposal.from_dict(
        {"tool": "fs.read", "target": "/tmp/g07-ticket-target"}))
    store = EscalationStore(tmp_path / "escalations")
    store.open_ticket("s1", proposal, deny(DenyReason.NO_POLICY_RULE, "test"))
    assert len(fsync_calls) >= 1


def test_checkpoint_save_fsyncs(tmp_path, fsync_calls):
    log, store, priv, _ = _log_with_keys(tmp_path)
    log.append("note", {"n": 1})
    checkpoint = attest_head(log, priv)
    fsync_calls.clear()
    store.save(checkpoint)
    assert len(fsync_calls) >= 1


def test_budget_reserve_fsyncs(tmp_path, fsync_calls):
    budget = SessionBudget(tmp_path / "budget")
    assert budget.try_reserve("s1", 0, 100, 1_000_000) is None
    assert len(fsync_calls) >= 1


def test_keypair_creation_fsyncs(tmp_path, fsync_calls):
    ensure_keypair(tmp_path / "keys")
    assert len(fsync_calls) >= 1


# -------------------------------------------------------------- C3 recheck

def test_revocation_between_authorize_and_execute_denies_without_running(
        tmp_path, policy_path, workspace):
    """Revoked after the dispatch-time check but before the exec: the tool
    never runs, and the trail shows allow-then-revoked under one digest —
    which is what happened."""
    stub = _StubExecutor(ToolResult(ok=True, output="ran", summary={}))
    mid_flight = _MidFlightRevocation()
    gate, token, state = _pep(tmp_path, policy_path, workspace, stub, mid_flight)

    response = gate.dispatch(
        {"tool": "fs.read", "target": str(workspace / "notes.txt")}, token)

    assert not response.allowed
    assert response.decision.reason == DenyReason.GRANT_REVOKED.value
    assert "never ran" in response.decision.detail
    assert response.ok is None
    assert stub.ran == []
    assert mid_flight.calls == 2  # dispatch check, then the pre-exec recheck
    decisions = _decisions(state)
    assert len(decisions) == 2
    assert decisions[0]["body"]["digest"] == decisions[1]["body"]["digest"]
    assert decisions[0]["body"]["decision"]["effect"] == "allow"
    assert decisions[1]["body"]["decision"]["effect"] == "deny"


def test_unrevoked_action_runs_once_with_a_single_decision_record(
        tmp_path, policy_path, workspace):
    """Control: with a real, empty revocation list the same action runs."""
    stub = _StubExecutor(ToolResult(ok=True, output="ran", summary={}))
    gate, token, state = _pep(
        tmp_path, policy_path, workspace, stub,
        RevocationList(tmp_path / "state" / "revoked-grants"))
    response = gate.dispatch(
        {"tool": "fs.read", "target": str(workspace / "notes.txt")}, token)
    assert response.allowed and response.ok is True
    assert len(stub.ran) == 1
    assert len(_decisions(state)) == 1


# ------------------------------------------------------------- C4 rotation

def test_keys_rotate_on_a_fresh_home_reseals_cleanly(cli_home, capsys):
    assert _run(cli_home, "keys", "rotate") == 0
    capsys.readouterr()
    assert _run(cli_home, "audit", "verify") == 0

    backups = sorted(cli_home["keys"].glob("rotated-*"))
    assert len(backups) == 1
    assert (backups[0] / "session_broker_ed25519.pem").exists()
    assert (backups[0] / "session_broker_ed25519.pub").exists()
    assert (backups[0] / "session_broker_ed25519.pub").read_bytes() != \
        (cli_home["keys"] / "session_broker_ed25519.pub").read_bytes()
    log = AuditLog(cli_home["state"] / "audit.log")
    rotations = [r for r in log.records() if r["event"] == EVENT_KEY_ROTATION]
    assert len(rotations) == 1
    body = rotations[0]["body"]
    assert body["backup"] == backups[0].name
    old_pub = (backups[0] / "session_broker_ed25519.pub").read_bytes()
    new_pub = (cli_home["keys"] / "session_broker_ed25519.pub").read_bytes()
    assert body["old_key_sha256"] == hashlib.sha256(old_pub).hexdigest()
    assert body["new_key_sha256"] == hashlib.sha256(new_pub).hexdigest()


def test_keys_rotate_refuses_uncheckpointed_records_then_succeeds(cli_home, capsys):
    """Records with no checkpoint abort the rotation without touching keys;
    checkpointing first lets it through."""
    AuditLog(cli_home["state"] / "audit.log").append("note", {"n": 1})
    pub_before = (cli_home["keys"] / "session_broker_ed25519.pub").read_bytes()

    assert _run(cli_home, "keys", "rotate") == 1
    assert "checkpoint" in capsys.readouterr().err
    assert (cli_home["keys"] / "session_broker_ed25519.pub").read_bytes() == pub_before
    assert list(cli_home["keys"].glob("rotated-*")) == []

    assert _run(cli_home, "audit", "checkpoint") == 0
    assert _run(cli_home, "keys", "rotate") == 0


def test_keys_rotate_refuses_a_broken_log_without_touching_keys(cli_home, capsys):
    with open(cli_home["state"] / "audit.log", "a", encoding="utf-8") as fh:
        fh.write("CORRUPT — not a record\n")
    pub_before = (cli_home["keys"] / "session_broker_ed25519.pub").read_bytes()

    assert _run(cli_home, "keys", "rotate") == 1
    assert "broken log" in capsys.readouterr().err
    assert (cli_home["keys"] / "session_broker_ed25519.pub").read_bytes() == pub_before
    assert list(cli_home["keys"].glob("rotated-*")) == []


def test_rotation_kills_tokens_minted_by_the_old_key(cli_home, capsys):
    """The same proposal allows before rotation and denies after — death by
    key mismatch through the real CLI path, no revocation entry needed."""
    (cli_home["workspace"] / "probe.txt").write_text("probe\n")
    token = _cli_token(cli_home, capsys)
    proposal = json.dumps({"tool": "fs.read",
                           "target": str(cli_home["workspace"] / "probe.txt")})
    assert _run(cli_home, "propose", proposal,
                 "--token", token, "--no-classifier") == 0
    assert _run(cli_home, "audit", "checkpoint") == 0
    assert _run(cli_home, "keys", "rotate") == 0

    rc = _run(cli_home, "propose", proposal,
              "--token", token, "--no-classifier")
    out = capsys.readouterr().out
    assert rc == 1 and "DENY" in out


def test_rotation_works_when_the_old_private_key_is_unloadable(cli_home, capsys):
    """A loose-permissioned key that `load` refuses is exactly when rotation
    is most needed — and it works, because the old pair is moved, never parsed."""
    AuditLog(cli_home["state"] / "audit.log").append("note", {"n": 1})
    assert _run(cli_home, "audit", "checkpoint") == 0
    priv = cli_home["keys"] / "session_broker_ed25519.pem"
    os.chmod(priv, 0o640)
    with pytest.raises(IsolationError, match="may already be copied"):
        load_private_key(cli_home["keys"])  # the old key is now unloadable

    assert _run(cli_home, "keys", "rotate") == 0
    capsys.readouterr()
    assert _run(cli_home, "audit", "verify") == 0

    assert (priv.stat().st_mode & 0o777) == 0o600  # the fresh key is locked down
    backup = next(iter(sorted(cli_home["keys"].glob("rotated-*"))))
    assert ((backup / "session_broker_ed25519.pem").stat().st_mode & 0o777) == 0o640


# ------------------------------------------------------------ C5 redaction

@pytest.mark.parametrize("secret", [
    JWT,
    PEM_PRIVATE,
    "password=hunter2",
    'api_key: "AKIA-FAKE-KEY"',
    "auth_token = abc123",
])
def test_known_secret_shapes_are_scrubbed(secret):
    assert secret not in redact_text(f"prefix {secret} suffix")
    assert REDACTED in redact_text(secret)


def test_innocent_text_passes_through_untouched():
    assert PEM_PUBLIC in redact_text(f"key block: {PEM_PUBLIC}")
    assert redact_text("nothing secret here, just a note") == \
        "nothing secret here, just a note"


def test_tool_error_bearing_a_real_token_is_scrubbed_from_the_log(
        tmp_path, policy_path, workspace):
    """The gate's own bearer token, echoed into tool stderr, must not mint a
    second copy in the log. Uses a genuinely minted token, not a fixture."""
    stub = _StubExecutor(ToolResult(ok=False, summary={}))
    gate, token, state = _pep(tmp_path, policy_path, workspace, stub, None)
    assert token.split(".")[1].startswith("eyJ")  # the shape this guards
    stub.result = ToolResult(
        ok=False, error=f"boom; token={token} rejected", summary={})

    response = gate.dispatch(
        {"tool": "fs.read", "target": str(workspace / "notes.txt")}, token)
    assert response.allowed and response.ok is False

    # The token is ASCII, so its absence from the raw bytes is exact; the
    # marker is checked on the parsed records because canonical JSON escapes
    # it (\\u27e8) on disk.
    logged = (state / "audit.log").read_text()
    assert token not in logged
    bodies = json.dumps([r["body"] for r in AuditLog(state / "audit.log").records()],
                        ensure_ascii=False)
    assert REDACTED in bodies


def test_ticket_stays_byte_exact_while_the_decision_record_is_redacted(
        tmp_path, policy_path, workspace, outside):
    """The operator reviewing the ticket sees the true bytes (0600,
    operator-owned); the log seen by log readers does not."""
    gate, token, state = _pep(
        tmp_path, policy_path, workspace,
        _StubExecutor(ToolResult(ok=True, summary={})), None)
    leaky = str(outside / f"leak-{JWT}.txt")
    response = gate.dispatch({"tool": "fs.read", "target": leaky}, token)

    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value
    ticket_file = state / "escalations" / f"{response.ticket.ticket_id}.json"
    assert JWT in ticket_file.read_text()  # byte-exact for the operator
    logged = (state / "audit.log").read_text()
    assert JWT not in logged
    bodies = json.dumps([r["body"] for r in AuditLog(state / "audit.log").records()],
                        ensure_ascii=False)
    assert REDACTED in bodies


# ----------------------------------------------------------------- C6 split

def test_authorized_but_failed_tool_reports_ok_false_with_a_failure_note(
        tmp_path, policy_path, workspace):
    """allowed=True + ok=False is 'authorized, attempted, failed' — the agent
    message and the execution record both say so."""
    gate, token, state = _pep(
        tmp_path, policy_path, workspace,
        _StubExecutor(ToolResult(ok=False, error="simulated failure",
                                 summary={})), None)
    response = gate.dispatch(
        {"tool": "fs.read", "target": str(workspace / "notes.txt")}, token)

    assert response.allowed is True
    assert response.ok is False
    assert "ran but failed" in response.as_agent_message()
    log = AuditLog(state / "audit.log")
    outcomes = [r for r in log.records() if r["event"] == EVENT_EXECUTION]
    assert len(outcomes) == 1 and outcomes[0]["body"]["ok"] is False


def test_denial_reports_ok_none_because_nothing_ran(
        tmp_path, policy_path, workspace, outside):
    stub = _StubExecutor(ToolResult(ok=True, summary={}))
    gate, token, _ = _pep(tmp_path, policy_path, workspace, stub, None)
    response = gate.dispatch(
        {"tool": "fs.read", "target": str(outside / "secret.txt")}, token)
    assert response.allowed is False
    assert response.ok is None
    assert stub.ran == []


def test_cli_propose_reports_exec_failed_with_exit_1(cli_home, capsys):
    """Authorized, attempted, tool failed: ALLOW on stdout, EXEC FAILED on
    stderr, exit 1 — the Unix contract for 'did not do the thing'."""
    token = _cli_token(cli_home, capsys)
    rc = _run(cli_home, "propose", json.dumps(
        {"tool": "fs.read",
         "target": str(cli_home["workspace"] / "no-such-file.txt")}),
        "--token", token, "--no-classifier")
    captured = capsys.readouterr()
    assert rc == 1
    assert "ALLOW" in captured.out
    assert "EXEC FAILED" in captured.err
