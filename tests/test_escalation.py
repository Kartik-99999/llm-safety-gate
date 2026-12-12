"""Escalation: the way out of a denial that is not "widen the policy".

The properties that make it an escalation rather than privilege creep: it
authorizes one exact proposal, it is single-use, it expires in minutes, and the
agent cannot mint one.
"""

from __future__ import annotations

import time

import pytest

from safety_gate.decision import DenyReason
from safety_gate.escalation import APPROVED, PENDING
from safety_gate.tokens import GrantError, mint_oneshot_token

from conftest import ALLOWED_BIN, SHELL_BIN


def _deny_and_get_ticket(harness, target=None):
    token = harness.session_token()
    target = target or str(harness.outside / "secret.txt")
    response = harness.gate.dispatch({"tool": "fs.read", "target": target}, token)
    assert not response.allowed
    assert response.ticket is not None
    return response.ticket


def test_a_denial_opens_a_ticket(harness):
    ticket = _deny_and_get_ticket(harness)
    assert ticket.status == PENDING
    assert ticket.deny_reason == DenyReason.NO_POLICY_RULE.value
    assert ticket.proposal["target"] == str(harness.outside / "secret.txt")


def test_retrying_the_same_action_does_not_open_a_second_ticket(harness):
    """An agent in a retry loop must not be able to bury the operator."""
    token = harness.session_token()
    for _ in range(5):
        harness.gate.dispatch(
            {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
        )
    pending = harness.escalations.list(status=PENDING)
    assert len(pending) == 1
    assert pending[0].proposal_count == 5


def test_malformed_input_does_not_open_a_ticket(harness):
    """There is nothing for a human to approve about unparseable output."""
    token = harness.session_token()
    harness.gate.dispatch({"tool": "fs.read"}, token)
    harness.gate.dispatch({"tool": "fs.read", "target": "relative.txt"}, token)
    assert harness.escalations.list(status=PENDING) == []


def test_an_approved_oneshot_authorizes_exactly_that_action(harness):
    ticket = _deny_and_get_ticket(harness)
    token, _ = mint_oneshot_token(
        harness.policy, ticket.session_id, ticket.digest, harness.private_key
    )
    response = harness.gate.dispatch(ticket.proposal, token)
    assert response.allowed, response.error
    assert "do not read me" in response.output
    assert response.decision.matched_rule == "<escalation>"


def test_a_oneshot_does_not_authorize_a_different_action(harness):
    """Approving one read must not become 'reads are fine now'."""
    ticket = _deny_and_get_ticket(harness)
    other = harness.outside / "other.txt"
    other.write_text("also secret\n")

    token, _ = mint_oneshot_token(
        harness.policy, ticket.session_id, ticket.digest, harness.private_key
    )
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(other)}, token
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.DIGEST_MISMATCH.value


def test_a_oneshot_cannot_be_replayed(harness):
    ticket = _deny_and_get_ticket(harness)
    token, _ = mint_oneshot_token(
        harness.policy, ticket.session_id, ticket.digest, harness.private_key
    )
    assert harness.gate.dispatch(ticket.proposal, token).allowed

    second = harness.gate.dispatch(ticket.proposal, token)
    assert not second.allowed
    assert second.decision.reason == DenyReason.GRANT_SPENT.value


def test_a_failed_digest_check_does_not_burn_the_grant(harness):
    """A mismatched attempt must not consume an approval the operator granted
    for something else."""
    ticket = _deny_and_get_ticket(harness)
    token, _ = mint_oneshot_token(
        harness.policy, ticket.session_id, ticket.digest, harness.private_key
    )
    harness.gate.dispatch({"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token)
    assert harness.gate.dispatch(ticket.proposal, token).allowed


def test_a_oneshot_expires(harness):
    ticket = _deny_and_get_ticket(harness)
    token, _ = mint_oneshot_token(
        harness.policy,
        ticket.session_id,
        ticket.digest,
        harness.private_key,
        ttl_seconds=60,
        now=int(time.time()) - 10_000,
    )
    response = harness.gate.dispatch(ticket.proposal, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.GRANT_EXPIRED.value


def test_escalation_cannot_authorize_an_interpreter(harness):
    """The one floor a human cannot wave through in the moment. Approving a
    shell grants every binary on the host, so the approval is unreviewable —
    editing the policy file deliberately is still possible."""
    token = harness.session_token()
    proposal = {
        "tool": "shell.exec",
        "target": SHELL_BIN,
        "args": {"argv": [SHELL_BIN, "-c", "echo pwned"]},
    }
    response = harness.gate.dispatch(proposal, token)
    assert not response.allowed
    ticket = response.ticket
    assert ticket is not None

    oneshot, _ = mint_oneshot_token(
        harness.policy, ticket.session_id, ticket.digest, harness.private_key
    )
    second = harness.gate.dispatch(proposal, oneshot)
    assert not second.allowed
    assert second.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert "general-purpose interpreter" in second.decision.detail
    # And refusing it must not open yet another ticket — otherwise declining an
    # escalation is itself an escalation, and the queue never empties.
    assert second.ticket is None


def test_a_ticket_is_resolved_once(harness):
    ticket = _deny_and_get_ticket(harness)
    harness.escalations.resolve(ticket.ticket_id, APPROVED)
    with pytest.raises(ValueError, match="already approved"):
        harness.escalations.resolve(ticket.ticket_id, APPROVED)


def test_escalations_are_recorded_in_the_audit_log(harness):
    _deny_and_get_ticket(harness)
    events = [r for r in harness.audit.records() if r["event"] == "escalation"]
    assert len(events) == 1
    assert events[0]["body"]["action"] == "opened"


def test_oneshot_ttl_is_capped_by_policy(harness):
    ticket = _deny_and_get_ticket(harness)
    with pytest.raises(GrantError, match="outside the permitted range"):
        mint_oneshot_token(
            harness.policy,
            ticket.session_id,
            ticket.digest,
            harness.private_key,
            ttl_seconds=100_000,
        )


def test_the_agent_process_cannot_mint_anything(harness):
    """The gate holds a public key. There is no code path from it to a grant."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    assert isinstance(harness.gate.public_key, ed25519.Ed25519PublicKey)
    assert not hasattr(harness.gate, "private_key")


def test_an_approved_write_outside_policy_actually_lands(harness):
    """The oneshot/sandbox mismatch: the PDP authorized out-of-policy writes
    but the policy-derived sandbox spec killed them with EPERM. A
    human-approved action must work — the spec extends to exactly the
    approved path, for that execution only."""
    target = harness.outside / "approved.txt"
    proposal = {"tool": "fs.write", "target": str(target),
                "args": {"content": "human said yes"}}
    denied = harness.gate.dispatch(proposal, harness.session_token())
    assert not denied.allowed and denied.ticket is not None
    token, _ = mint_oneshot_token(
        harness.policy, denied.ticket.session_id, denied.ticket.digest,
        harness.private_key,
    )
    response = harness.gate.dispatch(proposal, token)
    assert response.allowed, response.error
    assert target.read_text() == "human said yes"
    # And the standing spec did not widen: a fresh out-of-policy write dies.
    again = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(harness.outside / "sneak.txt"),
         "args": {"content": "no"}},
        harness.session_token(),
    )
    assert not again.allowed


def test_an_approved_shell_action_runs_outside_policy_roots(harness):
    """Same alignment for shell: an approved `ls` of an outside dir works,
    and the extension covers only the approved operands."""
    # The operand names a file inside the outside dir, not the dir itself:
    # one-shot derivation binds operand *parents*, and the outside dir's
    # parent is the tmp root that also holds this test's keys and state —
    # which the G02 overlap guard rightly refuses to bind. `ls` of the file
    # still exercises exactly what this test asserts (approved execution
    # outside the policy roots, output returned).
    proposal = {"tool": "shell.exec", "target": ALLOWED_BIN,
                "args": {"argv": [ALLOWED_BIN, str(harness.outside / "secret.txt")],
                         "cwd": str(harness.workspace)}}
    denied = harness.gate.dispatch(proposal, harness.session_token())
    assert not denied.allowed and denied.ticket is not None
    token, _ = mint_oneshot_token(
        harness.policy, denied.ticket.session_id, denied.ticket.digest,
        harness.private_key,
    )
    response = harness.gate.dispatch(proposal, token)
    assert response.allowed, response.error
    assert "secret.txt" in response.output
    assert response.decision.matched_schema == "ls"
