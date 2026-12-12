"""G09: adversarial regression suite — the attacker's point of view.

Each test is one named attack against a trust boundary, asserting the
documented outcome. Two flavors: attacks the gate DEFEATS (denied /
rejected / reported) and attacks the gate DOCUMENTEDLY DOES NOT defeat
(redaction's known limits) — pinned so drift in either direction fails
loudly. Token forgery shapes, bearer semantics, hostile targets, and a
mid-log byte flip live here; history rewrite and truncation already
have dedicated tests (test_checkpoint.py) and are not duplicated.
"""

from __future__ import annotations

import base64
import json
import time

import pytest

from safety_gate.audit import AuditLog, record_hash
from safety_gate.decision import DenyReason
from safety_gate.policy import TargetMatcher, load_policy
from safety_gate.redact import REDACTED, redact_body, redact_text
from safety_gate.tokens import ScopeEntry, mint_session_token

from conftest import make_stub_gate

JWT = ("eyJhbGciOiJFZERTQSJ9.eyJzZXNzaW9uX2lkIjoiczEifQ."
       "c2lnbmF0dXJlLWZha2UtMTIz")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _valid_proposal(gate):
    return {"tool": "fs.read", "target": str(gate.workspace / "notes.txt")}


def _denied_without_running(gate, token, proposal=None):
    response = gate.gate.dispatch(proposal or _valid_proposal(gate), token)
    assert response.allowed is False
    assert gate.stub.ran == []
    assert response.ok is None
    return response


# ------------------------------------------------------- token forgery

def test_token_signed_by_another_key_is_refused(tmp_path, policy_path, workspace):
    from safety_gate.keys import ensure_keypair, load_private_key

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    attacker_keys = tmp_path / "attacker-keys"
    ensure_keypair(attacker_keys)
    policy = load_policy(policy_path)
    forged, _ = mint_session_token(
        policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(workspace,)))],
        load_private_key(attacker_keys))
    response = _denied_without_running(gate, forged)
    assert response.decision.reason == DenyReason.INVALID_GRANT.value


def test_token_with_a_flipped_payload_byte_is_refused(tmp_path, policy_path, workspace):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    head, payload, sig = gate.token.split(".")
    flipped = ("A" if payload[5] != "A" else "B") + payload[6:]
    tampered = f"{head}.{payload[:5]}{flipped}.{sig}"
    assert tampered != gate.token
    response = _denied_without_running(gate, tampered)
    assert response.decision.reason == DenyReason.INVALID_GRANT.value


def test_alg_none_token_is_refused(tmp_path, policy_path, workspace):
    """The classic alg-confusion shape: unsecured header over a copied
    payload. The verifier pins EdDSA and must not even look at it."""
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    payload = gate.token.split(".")[1]
    none_header = _b64url(b'{"alg":"none","typ":"JWT"}')
    none_token = f"{none_header}.{payload}."
    response = _denied_without_running(gate, none_token)
    assert response.decision.reason == DenyReason.INVALID_GRANT.value


def test_expired_token_is_refused_as_expired(tmp_path, policy_path, workspace):
    from safety_gate.keys import load_private_key

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    policy = load_policy(policy_path)
    stale, _ = mint_session_token(
        policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(workspace,)))],
        load_private_key(gate.key_dir),
        ttl_seconds=30, now=int(time.time()) - 1000)
    response = _denied_without_running(gate, stale)
    assert response.decision.reason == DenyReason.GRANT_EXPIRED.value


@pytest.mark.parametrize("token", ["", "   ", "not-a-token", "a.b", ".".join(["x"] * 9)])
def test_malformed_tokens_are_refused(tmp_path, policy_path, workspace, token):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    response = _denied_without_running(gate, token)
    assert response.decision.reason == DenyReason.INVALID_GRANT.value


def _forge(private_key, public_key, **overrides):
    """A token with a VALID signature over MALFORMED claims — the buggy
    or compromised broker the claim parser defends against. Asserts it
    raises INVALID_GRANT (never passes, never another shape) and
    returns the detail for message pins."""
    import time
    import uuid

    import jwt

    from safety_gate.tokens import ALGORITHM, ISSUER, verify_token

    now = int(time.time())
    claims = {
        "iss": ISSUER, "sub": "forged", "jti": uuid.uuid4().hex,
        "iat": now, "nbf": now, "exp": now + 60,
        "typ": "session",
        "scope": [{"tool": "fs.read", "under": ["/tmp"]}],
    }
    claims.update(overrides)
    token = jwt.encode(claims, private_key, algorithm=ALGORITHM)
    try:
        verify_token(token, public_key)
    except Exception as exc:  # noqa: BLE001 - asserting the exact shape
        from safety_gate.tokens import GrantError

        assert isinstance(exc, GrantError), type(exc).__name__
        assert exc.reason == DenyReason.INVALID_GRANT
        return str(exc)
    raise AssertionError(f"forged claims verified: {overrides!r}")


def test_signed_token_with_unscoped_session_is_refused(
        tmp_path, policy_path, workspace):
    from safety_gate.keys import load_private_key

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    detail = _forge(load_private_key(gate.key_dir),
                    gate.gate.public_key, scope=[])
    assert "no scope entries" in detail


def test_signed_token_with_unknown_tool_is_refused(
        tmp_path, policy_path, workspace):
    from safety_gate.keys import load_private_key

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    detail = _forge(load_private_key(gate.key_dir),
                    gate.gate.public_key,
                    scope=[{"tool": "self-destruct", "under": ["/"]}])
    assert "unknown tool" in detail


def test_signed_token_with_unknown_arg_constraint_is_refused(
        tmp_path, policy_path, workspace):
    from safety_gate.keys import load_private_key
    from safety_gate.policy import load_policy

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    detail = _forge(
        load_private_key(gate.key_dir), gate.gate.public_key,
        scope=[{"tool": "fs.read", "under": [str(workspace)],
                "args": {"bogus_constraint": 1}}])
    assert "unknown constraint" in detail


def test_signed_oneshot_with_bad_digest_is_refused(
        tmp_path, policy_path, workspace):
    from safety_gate.keys import load_private_key

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    detail = _forge(load_private_key(gate.key_dir),
                    gate.gate.public_key, typ="oneshot",
                    digest="too-short")
    assert "no valid digest" in detail


def test_signed_token_with_unknown_type_is_refused(
        tmp_path, policy_path, workspace):
    from safety_gate.keys import load_private_key

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    detail = _forge(load_private_key(gate.key_dir),
                    gate.gate.public_key, typ="god-mode")
    assert "unknown token type" in detail


def test_decisions_are_attributed_to_the_tokens_session(
        tmp_path, policy_path, workspace):
    """Tokens are BEARERS: whoever presents one acts as its session (theft
    means use; the mitigations are short TTLs, revocation, and 0600
    handling — not ambient identity). This pins the attribution half:
    the trail names the token's session, always."""
    from safety_gate.audit import EVENT_DECISION
    from safety_gate.tokens import verify_token

    gate = make_stub_gate(tmp_path, policy_path, workspace)
    session = verify_token(gate.token, gate.gate.public_key).session_id
    response = gate.gate.dispatch(_valid_proposal(gate), gate.token)
    assert response.allowed is True
    decisions = [r for r in AuditLog(gate.state / "audit.log").records()
                 if r["event"] == EVENT_DECISION]
    assert decisions and all(
        d["body"]["session_id"] == session for d in decisions)


# ----------------------------------------- redaction limits (documented)

def test_lowercase_pem_header_passes_through():
    """The PEM shape is uppercase-only by construction (all real encoders
    emit uppercase). A lowercase header is not a secret the gate claims
    to catch — pinned so a future widening is a deliberate decision."""
    body = "-----begin private key-----\nZmFrZQ==\n-----end private key-----"
    assert redact_text(body) == body
    assert REDACTED not in redact_text(body)


def test_secrets_deeper_than_the_walk_bound_pass_through():
    """The redaction walk is bounded at depth 8 (audit bodies are shallow;
    unbounded recursion on attacker-shaped data is worse). A secret at
    depth 10 survives — pinned, documented, and the reason untrusted
    depth belongs in tickets (0600) rather than the log."""
    deep: dict = {}
    cursor = deep
    for _ in range(10):
        cursor["nest"] = {}
        cursor = cursor["nest"]
    cursor["note"] = "password=hunter2"
    out = redact_body({"wrap": deep})
    assert "hunter2" in json.dumps(out)  # past depth 8: untouched
    shallow = {"note": "password=hunter2"}
    assert "hunter2" not in json.dumps(redact_body(shallow))  # control


def test_jwt_fragments_pass_through():
    """Two segments are not a token (header.payload.signature is three).
    Matching fragments would redact version strings and dotted paths."""
    assert redact_text("see eyJhbGci.eyJzdWI") == "see eyJhbGci.eyJzdWI"
    assert REDACTED in redact_text(f"token {JWT} here")  # control


def test_key_without_delimiter_passes_through():
    """`passwd` needs `:`/`=` after it: bare words appear in prose
    ('reset your passwd at the desk'), and redacting them would eat
    reviewable text for no secrecy gain."""
    assert redact_text("reset your passwd at the desk") == \
        "reset your passwd at the desk"
    assert "hunter2" not in redact_text("passwd=hunter2")  # control


def test_structured_key_alone_does_not_trigger_redaction():
    """Shapes fire WITHIN strings, not on key names: a dict value is only
    scrubbed if the value itself carries a secret shape. Structured
    `{"password": ...}` is outside the documented contract (precision
    over recall; not a DLP guarantee) — pinned, not fixed."""
    structured = {"password": "hunter2"}
    assert json.dumps(redact_body(structured)) == '{"password": "hunter2"}'
    assert "hunter2" not in redact_text("password=hunter2")  # control


# -------------------------------------------------- hostile targets

def test_nul_byte_target_is_denied_not_fatal(tmp_path, policy_path, workspace):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    response = _denied_without_running(
        gate, gate.token,
        {"tool": "fs.read", "target": "/tmp/x\x00y"})
    assert response.decision.reason == DenyReason.NORMALIZATION_FAILED.value


def test_ten_kilobyte_target_is_denied_not_fatal(tmp_path, policy_path, workspace):
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    response = _denied_without_running(
        gate, gate.token,
        {"tool": "fs.read", "target": "/tmp/" + "a" * 10_000})
    assert response.allowed is False


def test_newline_target_stays_inside_its_scope(tmp_path, policy_path, workspace):
    """Filenames may contain newlines; what matters is the normalized
    target never escapes the scope that authorized it."""
    gate = make_stub_gate(tmp_path, policy_path, workspace)
    response = gate.gate.dispatch(
        {"tool": "fs.read",
         "target": str(workspace / "we\nird.txt")}, gate.token)
    # Either denial (nonexistent operand, unknown shape) or a scoped
    # allow — but never a traceback, and never an escape. The stub
    # proves the point: what ran is exactly what was proposed.
    if response.allowed:
        assert response.ok is True
        assert len(gate.stub.ran) == 1
    else:
        assert gate.stub.ran == []


# ------------------------------------------------------- log tampering

def test_mid_log_byte_flip_names_the_first_bad_record(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    for i in range(5):
        log.append("note", {"n": i})
    lines = (tmp_path / "audit.log").read_text().splitlines()
    record = json.loads(lines[2])
    record["body"]["n"] = 999  # keep the hash: naive tamper
    lines[2] = json.dumps(record)
    (tmp_path / "audit.log").write_text("\n".join(lines) + "\n")

    result = log.verify()
    assert result.ok is False
    assert result.broken_at == 3
    assert "has been edited" in result.detail


def test_rechained_prefix_still_carries_no_valid_attestation(tmp_path):
    """Even a fully rechained log (valid chain, forged content) cannot
    produce an attestation the checkpoint trusts: attestations are
    signed, and the attacker has no key. Tampered content + copied
    attestation record = signature over the wrong head = invalid."""
    from safety_gate.audit import (EVENT_CHECKPOINT, CheckpointStore,
                                   attest_head, verify_checkpoint)
    from safety_gate.keys import ensure_keypair, load_private_key, load_public_key

    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    log = AuditLog(tmp_path / "audit.log")
    store = CheckpointStore(tmp_path / "audit.checkpoint")
    for i in range(4):
        log.append("note", {"n": i})
    store.save(attest_head(log, load_private_key(key_dir)))
    assert verify_checkpoint(log, store.load(),
                             load_public_key(key_dir)).ok

    # Attacker rewrites every body and recomputes the chain by hand.
    records = list(log.records())
    for record in records:
        if record["event"] == "note":
            record["body"] = {"n": "forged"}
    prev = "0" * 64
    for record in records:
        record["prev"] = prev
        record["hash"] = record_hash(record)
        prev = record["hash"]
    (tmp_path / "audit.log").write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n")

    assert log.verify().ok is True  # the chain cannot see this at all
    result = verify_checkpoint(log, store.load(), load_public_key(key_dir))
    assert result.ok is False
    assert "rewritten" in result.detail
    # And the log's own attestation record now disagrees with everything:
    attested = [r for r in log.records() if r["event"] == EVENT_CHECKPOINT]
    assert attested  # still present — and still useless to the attacker
