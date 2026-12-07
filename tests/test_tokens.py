"""Capability tokens.

The properties worth having: a token cannot be forged, cannot be widened by
its holder, cannot outlive its expiry, and cannot be minted for more than the
policy ceiling permits.
"""

from __future__ import annotations

import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from safety_gate.decision import DenyReason
from safety_gate.keys import ensure_keypair, load_private_key, load_public_key
from safety_gate.policy import TargetMatcher
from safety_gate.tokens import (
    ISSUER,
    ScopeEntry,
    SpendLedger,
    GrantError,
    mint_oneshot_token,
    mint_session_token,
    verify_token,
)

from conftest import ALLOWED_BIN, DENIED_BIN


def test_mint_and_verify_roundtrip(harness):
    token = harness.session_token()
    grant = verify_token(token, harness.gate.public_key)
    assert grant.typ == "session"
    assert grant.session_id.startswith("sess-")
    assert len(grant.scopes) == 3


def test_refuses_to_mint_a_scope_policy_does_not_cover(harness):
    """A session cannot ask for more than the ceiling, even at mint time."""
    with pytest.raises(GrantError, match="no policy rule"):
        harness.session_token(
            [ScopeEntry("fs.read", TargetMatcher(under=(harness.outside,)))]
        )


def test_refuses_to_mint_a_scope_for_an_unlisted_binary(harness):
    with pytest.raises(GrantError, match="no policy rule"):
        harness.session_token(
            [ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({DENIED_BIN})))]
        )


def test_refuses_to_mint_args_looser_than_the_ceiling(harness):
    with pytest.raises(GrantError, match="exceeds the ceiling"):
        harness.session_token(
            [
                ScopeEntry(
                    "fs.write",
                    TargetMatcher(under=(harness.workspace,)),
                    args={"max_bytes": 1_000_000},
                )
            ]
        )


def test_refuses_to_mint_an_empty_scope(harness):
    """A token granting nothing is a token whose only purpose is to look like
    authorization."""
    with pytest.raises(GrantError, match="at least one scope entry"):
        harness.session_token([])


def test_refuses_a_ttl_beyond_the_policy_maximum(harness):
    with pytest.raises(GrantError, match="outside the permitted range"):
        harness.session_token(ttl_seconds=100_000)


def test_expired_token_is_rejected(harness):
    past = int(time.time()) - 10_000
    token, _ = mint_session_token(
        harness.policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(harness.workspace,)))],
        harness.private_key,
        ttl_seconds=60,
        now=past,
    )
    with pytest.raises(GrantError, match="expired"):
        verify_token(token, harness.gate.public_key)


def test_token_signed_by_another_key_is_rejected(harness, tmp_path):
    other_dir = tmp_path / "attacker-keys"
    ensure_keypair(other_dir)
    token, _ = mint_session_token(
        harness.policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(harness.workspace,)))],
        load_private_key(other_dir),
    )
    with pytest.raises(GrantError, match="invalid capability token"):
        verify_token(token, harness.gate.public_key)


def _b64(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _forge(header: dict, claims: dict, sig: bytes) -> str:
    import json

    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing_input}.{_b64(sig)}"


def _wide_open_claims() -> dict:
    now = int(time.time())
    return {
        "iss": ISSUER, "sub": "sess-forged", "jti": "forged",
        "iat": now, "nbf": now, "exp": now + 600,
        "typ": "session",
        "scope": [{"tool": "fs.read", "under": ["/"]}],
    }


def test_algorithm_confusion_is_rejected(harness, tmp_path):
    """The classic JWT foothold: re-sign with HS256 using the *public* key as
    the HMAC secret, betting the verifier picks its algorithm from the header.
    Assembled by hand because PyJWT will not help you build it.

    Pinning `algorithms=["EdDSA"]` in verify_token is what stops it.
    """
    import hmac
    import hashlib
    import json

    pub_pem = load_public_key(tmp_path / "keys").public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    header = {"alg": "HS256", "typ": "JWT"}
    claims = _wide_open_claims()
    signing_input = (
        f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    ).encode()
    sig = hmac.new(pub_pem, signing_input, hashlib.sha256).digest()

    with pytest.raises(GrantError):
        verify_token(_forge(header, claims, sig), harness.gate.public_key)


def test_none_algorithm_is_rejected(harness):
    """`alg: none` with an empty signature — the other half of the same trick."""
    with pytest.raises(GrantError):
        verify_token(
            _forge({"alg": "none", "typ": "JWT"}, _wide_open_claims(), b""),
            harness.gate.public_key,
        )


def test_tampered_payload_is_rejected(harness):
    """Widening the scope by editing the payload breaks the signature."""
    token = harness.session_token()
    header, payload, sig = token.split(".")
    import base64, json

    def b64d(s: str) -> bytes:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    claims = json.loads(b64d(payload))
    claims["scope"] = [{"tool": "fs.read", "under": ["/"]}]
    tampered = base64.urlsafe_b64encode(
        json.dumps(claims).encode()
    ).decode().rstrip("=")
    with pytest.raises(GrantError):
        verify_token(f"{header}.{tampered}.{sig}", harness.gate.public_key)


def test_empty_token_is_rejected(harness):
    with pytest.raises(GrantError, match="no capability token"):
        verify_token("", harness.gate.public_key)


def test_oneshot_requires_a_real_digest(harness):
    with pytest.raises(GrantError, match="sha256 hex digest"):
        mint_oneshot_token(harness.policy, "sess-1", "not-a-digest", harness.private_key)


def test_spend_ledger_is_single_use(tmp_path):
    ledger = SpendLedger(tmp_path / "spent")
    assert ledger.try_spend("abc") is True
    assert ledger.try_spend("abc") is False
    assert ledger.is_spent("abc") is True
    assert ledger.is_spent("def") is False


def test_private_key_is_not_world_readable(tmp_path):
    priv, _ = ensure_keypair(tmp_path / "k")
    assert (Path(priv).stat().st_mode & 0o777) == 0o600


# ---------------------------------------------------------------- revocation

def test_a_revoked_session_is_refused(harness):
    from safety_gate.tokens import verify_token

    token = harness.session_token()
    before = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert before.allowed
    # The session id is inside the verified grant; revoke by what the CLI knows.
    grant = verify_token(token, harness.gate.public_key)
    harness.revocations.revoke_session(grant.session_id)
    after = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert not after.allowed
    assert after.decision.reason == DenyReason.GRANT_REVOKED.value
    # And the refusal is logged, like every other denial.
    decisions = [r for r in harness.audit.records() if r["event"] == "decision"]
    assert decisions[-1]["body"]["decision"]["reason"] == DenyReason.GRANT_REVOKED.value


def test_revoking_one_grant_leaves_the_session_working(harness):
    from safety_gate.tokens import mint_session_token, verify_token
    from safety_gate.policy import TargetMatcher
    from safety_gate.tokens import ScopeEntry

    scopes = [ScopeEntry("fs.read", TargetMatcher(under=(harness.workspace,)))]
    token_a, _ = mint_session_token(harness.policy, scopes, harness.private_key)
    token_b, _ = mint_session_token(harness.policy, scopes, harness.private_key)
    grant_a = verify_token(token_a, harness.gate.public_key)
    harness.revocations.revoke_grant(grant_a.jti)
    proposal = {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}
    assert not harness.gate.dispatch(proposal, token_a).allowed
    assert harness.gate.dispatch(proposal, token_b).allowed


def test_revoking_a_session_kills_its_oneshot_too(harness):
    from safety_gate.tokens import mint_oneshot_token, verify_token

    token = harness.session_token()
    grant = verify_token(token, harness.gate.public_key)
    proposal = {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}
    denied = harness.gate.dispatch(proposal, token)
    assert denied.ticket is not None
    oneshot, _ = mint_oneshot_token(
        harness.policy, grant.session_id, denied.ticket.digest, harness.private_key
    )
    harness.revocations.revoke_session(grant.session_id)
    retry = harness.gate.dispatch(proposal, oneshot)
    assert not retry.allowed
    assert retry.decision.reason == DenyReason.GRANT_REVOKED.value


def test_revocation_is_idempotent_and_empty_by_default(tmp_path):
    from safety_gate.tokens import RevocationList

    revoked = RevocationList(tmp_path / "revoked")
    assert revoked.revoked("sess", "jti") is False
    revoked.revoke_session("sess")
    revoked.revoke_session("sess")
    assert revoked.revoked("sess", "anything") is True
    assert revoked.revoked("other", "anything") is False


def test_the_ledger_and_revocation_files_are_not_world_readable(tmp_path):
    from safety_gate.tokens import RevocationList

    ledger = SpendLedger(tmp_path / "spent")
    revoked = RevocationList(tmp_path / "revoked")
    assert (ledger.path.stat().st_mode & 0o777) == 0o600
    assert (revoked.path.stat().st_mode & 0o777) == 0o600
