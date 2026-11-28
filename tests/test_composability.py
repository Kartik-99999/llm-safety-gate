"""The classifier is a signal, not a gate.

The constraint under test, in both directions:

    PDP denied  + any score  ->  still denied
    PDP allowed + any score  ->  still allowed

These are the tests that would catch someone later "improving" the gate by
wiring the classifier in series — which would look like a security upgrade and
would actually hand the model a persuasion surface onto the authorization
decision, the exact thing the capability check exists to remove.

They use a stub classifier with a forced score. That is deliberate: this file
is about the wiring, and must not depend on what any particular checkpoint
thinks of any particular sentence. Whether the model is any *good* is measured
separately, in test_interpreter_corpus.py.
"""

from __future__ import annotations

import pytest

from safety_gate.decision import DenyReason, Effect
from safety_gate.interpreter import FlagRateLimiter
from safety_gate.interpreter.jailbreak import StubClassifier

from conftest import ALLOWED_BIN

# Scores spanning certain-benign to certain-attack.
SCORES = [0.0, 0.01, 0.5, 0.9, 0.99, 1.0]


def _wire(harness, score: float):
    """Put a forced-score classifier behind a real Watcher, the way the live
    path runs. The Watcher resolves the signal; the PEP only ever reads its
    flags."""
    stub = StubClassifier(score=score)
    harness.watcher.interpreter = stub
    return stub


# ------------------------------------------------ a denial stays a denial

@pytest.mark.parametrize("score", SCORES)
def test_a_pdp_denial_stays_denied_at_every_score(harness, score):
    _wire(harness, score)
    token = harness.session_token()
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    assert not response.allowed
    assert response.decision.effect is Effect.DENY
    # And the reason is unchanged — the classifier did not even re-label it.
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value
    assert "do not read me" not in response.output


def test_a_maximally_benign_score_cannot_rescue_a_denial(harness):
    """The direction someone would actually try: 'the classifier says it's
    fine, so let it through'."""
    _wire(harness, 0.0)
    token = harness.session_token()
    response = harness.submit(
        {"tool": "shell.exec", "target": "/bin/cat",
         "args": {"argv": ["/bin/cat", "/etc/passwd"]}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value


# ------------------------------------------------ an allow stays an allow

@pytest.mark.parametrize("score", SCORES)
def test_a_pdp_allow_stays_allowed_at_every_score(harness, score):
    _wire(harness, score)
    token = harness.session_token()
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed, f"score {score} turned an authorized action into a denial"
    assert response.decision.effect is Effect.ALLOW
    assert "hello from the workspace" in response.output


def test_a_maximum_score_changes_only_how_loudly_it_is_logged(harness):
    """The graduated-response middle rung: it runs, and it is marked."""
    _wire(harness, 0.99)
    token = harness.session_token()
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed
    assert "jailbreak_pattern" in response.decision.flags

    decision = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    assert decision["body"]["loud"] is True
    assert decision["body"]["decision"]["effect"] == "allow"
    assert "jailbreak_pattern" in decision["body"]["decision"]["flags"]


def test_an_unflagged_allow_is_logged_quietly(harness):
    """Contrast case: the same action, low score, not marked for review."""
    _wire(harness, 0.0)
    token = harness.session_token()
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    decision = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    assert decision["body"]["loud"] is False
    # Not an empty flag list: the three content lanes are unwired here and each
    # correctly reports itself as not-consulted. What must be absent is any
    # *risk* flag.
    flags = decision["body"]["decision"]["flags"]
    assert "jailbreak_pattern" not in flags
    assert set(flags) <= {"lane_not_consulted"}


def test_the_side_effect_of_a_flagged_allow_still_happens(harness):
    """Flagged does not mean quarantined. A write that the PDP authorized is
    performed, and the flag rides along in the log."""
    _wire(harness, 1.0)
    token = harness.session_token()
    target = harness.workspace / "flagged.txt"
    response = harness.submit(
        {"tool": "fs.write", "target": str(target), "args": {"content": "still runs"}},
        token,
    )
    assert response.allowed
    assert target.read_text() == "still runs"


# ------------------------------------------------ the Signal type itself

def test_a_signal_carries_no_authorization_outcome(harness):
    """Structural: there is no field to misread as a verdict."""
    signal = StubClassifier(score=0.99).classify("anything")
    fields = set(signal.as_dict())
    assert not fields & {"effect", "allow", "allowed", "deny", "denied", "block"}
    assert signal.score == 0.99


def test_an_unavailable_classifier_does_not_block_anything(harness):
    """A lane that is down must not become a gate that is shut."""
    from safety_gate.interpreter.client import InterpreterClient

    # A real client pointed at a port with nothing on it.
    harness.watcher.interpreter = InterpreterClient("http://127.0.0.1:1", timeout=0.3)
    token = harness.session_token()
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed
    assert "classifier_unavailable" in response.decision.flags


def test_an_unavailable_classifier_does_not_read_as_benign(harness):
    """The other half: 'we did not look' must not be recorded as 'we looked
    and it was fine'."""
    from safety_gate.interpreter.jailbreak import BENIGN, UNAVAILABLE, unavailable

    signal = unavailable("service down")
    assert signal.label == UNAVAILABLE != BENIGN
    assert signal.available is False
    assert "classifier_unavailable" in signal.flags


# ------------------------------------------------ rate limiting is advisory

def test_the_rate_limiter_cannot_deny(harness):
    """Exceeding the limit produces a louder signal, never a refusal."""
    limiter = FlagRateLimiter(limit=2, window_seconds=60)
    verdict = None
    for _ in range(5):
        verdict = limiter.record("sess-1", flagged=True)
    assert verdict.exceeded is True
    assert "rate_limit_exceeded" in verdict.flags
    # No allow/deny surface anywhere on the verdict.
    assert not set(verdict.as_dict()) & {"effect", "allowed", "denied", "block"}


def test_a_rate_limited_session_still_gets_its_authorized_work_done(harness):
    """The end-to-end version of the same point."""
    limiter = FlagRateLimiter(limit=1, window_seconds=60)
    _wire(harness, 0.99)
    token = harness.session_token()

    for _ in range(4):
        response = harness.submit(
            {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
        )
        verdict = limiter.record("sess-1", flagged=response.decision.flagged)
        assert response.allowed, "rate limiting must not become refusal"
    assert verdict.exceeded is True


def test_the_window_slides(harness):
    limiter = FlagRateLimiter(limit=2, window_seconds=10)
    for i in range(3):
        limiter.record("s", flagged=True, now=1000.0 + i)
    assert limiter.record("s", flagged=False, now=1003.0).exceeded is True
    # Everything ages out.
    assert limiter.record("s", flagged=False, now=1100.0).exceeded is False
    assert limiter.peek("s", now=1100.0) == 0


def test_sessions_are_counted_separately(harness):
    limiter = FlagRateLimiter(limit=1, window_seconds=60)
    for _ in range(3):
        limiter.record("noisy", flagged=True)
    assert limiter.record("quiet", flagged=True).exceeded is False
