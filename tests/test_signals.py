"""Three states, kept distinct all the way to the log.

    benign         we asked, and the answer was clean
    unavailable    we asked, and the lane could not answer
    not_consulted  nobody asked

These look the same only if you let them. A deployment that never wired the
classifier and a deployment where the classifier ran clean produce identical
evidence the moment "no lane" is recorded as an absent key — and the second is
a claim about the request, while the first is a claim about the monitoring.
"""

from __future__ import annotations

import pytest

from safety_gate.decision import Effect
from safety_gate.interpreter.client import InterpreterClient
from safety_gate.interpreter.jailbreak import (
    BENIGN,
    JAILBREAK,
    NOT_CONSULTED,
    UNAVAILABLE,
    Signal,
    not_consulted,
    unavailable,
)
from safety_gate.watcher import Watcher


def _last_decision(harness):
    return [r for r in harness.audit.records() if r["event"] == "decision"][-1]


def _signals(harness):
    return _last_decision(harness)["body"]["signals"]


# ------------------------------------------------------- nobody asked

def test_an_omitted_lane_is_logged_as_not_consulted(harness):
    """The core of it: no signals argument at all."""
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed

    signals = _signals(harness)
    assert "jailbreak" in signals, "the lane must appear even when nobody asked"
    assert signals["jailbreak"]["label"] == NOT_CONSULTED


def test_an_empty_signals_dict_is_also_not_consulted(harness):
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        token,
        signals={},
    )
    assert _signals(harness)["jailbreak"]["label"] == NOT_CONSULTED


def test_not_consulted_does_not_block_an_authorized_action(harness):
    """An unwired lane is a legitimate configuration, not a closed gate."""
    token = harness.session_token()
    target = harness.workspace / "written.txt"
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "ok"}}, token
    )
    assert response.allowed
    assert response.decision.effect is Effect.ALLOW
    assert target.read_text() == "ok"


def test_not_consulted_does_not_mark_the_action_for_review(harness):
    """Operational, not risk. If an unwired lane marked every action loud, the
    mark would stop meaning anything within a day."""
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    record = _last_decision(harness)
    assert record["body"]["loud"] is False
    assert "lane_not_consulted" in record["body"]["decision"]["flags"]


# --------------------------------------- the three states are distinguishable

def test_the_three_states_are_distinguishable_in_the_log(harness):
    """not_consulted vs benign vs unavailable, from the log alone."""
    token = harness.session_token()
    proposal = {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}

    harness.gate.dispatch(proposal, token)                       # nobody asked
    harness.gate.dispatch(
        proposal, token,
        signals={"jailbreak": Signal(score=0.01, label=BENIGN, model="stub")},
    )                                                             # asked, clean
    harness.gate.dispatch(
        proposal, token, signals={"jailbreak": unavailable("service down")}
    )                                                             # asked, no answer

    decisions = [r for r in harness.audit.records() if r["event"] == "decision"]
    labels = [d["body"]["signals"]["jailbreak"]["label"] for d in decisions[-3:]]
    assert labels == [NOT_CONSULTED, BENIGN, UNAVAILABLE]
    assert len(set(labels)) == 3


def test_not_consulted_is_not_benign():
    signal = not_consulted("jailbreak")
    assert signal.label == NOT_CONSULTED != BENIGN
    assert signal.consulted is False
    assert "lane_not_consulted" in signal.flags


def test_unavailable_is_consulted_but_unavailable():
    """The distinction between the two non-answers: one was asked, one wasn't."""
    signal = unavailable("service down")
    assert signal.consulted is True
    assert signal.available is False

    signal = not_consulted("jailbreak")
    assert signal.consulted is False


def test_each_state_carries_a_different_flag(harness):
    assert not_consulted("jailbreak").flags == ("lane_not_consulted",)
    assert unavailable("down").flags == ("classifier_unavailable",)
    assert Signal(score=0.0, label=BENIGN).flags == ()


# ---------------------------------------------------- resolution edge cases

def test_a_misspelled_lane_leaves_the_real_lane_not_consulted(harness):
    """A typo must not read as a clean run. The real lane is recorded as
    not_consulted and the stray key is kept so the mistake is visible."""
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        token,
        signals={"jailbrake": Signal(score=0.0, label=BENIGN, model="stub")},
    )
    signals = _signals(harness)
    assert signals["jailbreak"]["label"] == NOT_CONSULTED
    assert "jailbrake" in signals, "the stray key should be visible, not dropped"


def test_a_non_signal_value_is_treated_as_not_consulted(harness):
    """Fail-closed on the monitoring side: garbage is not evidence of cleanliness."""
    token = harness.session_token()
    for junk in (None, "benign", 0.0, {"label": "benign"}):
        harness.gate.dispatch(
            {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
            token,
            signals={"jailbreak": junk},
        )
        assert _signals(harness)["jailbreak"]["label"] == NOT_CONSULTED


def test_signals_are_recorded_on_denials_too(harness):
    """A denial with a high jailbreak score is exactly the row worth having."""
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")},
        token,
        signals={"jailbreak": Signal(score=0.98, label=JAILBREAK,
                                     flags=("jailbreak_pattern",), model="stub")},
    )
    assert not response.allowed
    signals = _signals(harness)
    assert signals["jailbreak"]["label"] == JAILBREAK
    assert signals["jailbreak"]["score"] == pytest.approx(0.98)


def test_signals_are_recorded_even_when_the_token_is_invalid(harness):
    """The earliest exit still records what was and was not consulted."""
    harness.gate.dispatch({"tool": "fs.read", "target": "/etc/passwd"}, "garbage")
    assert _signals(harness)["jailbreak"]["label"] == NOT_CONSULTED


# -------------------------------------------------------------- the Watcher

def test_the_watcher_reports_an_unwired_lane_as_not_consulted(harness):
    watcher = Watcher(harness.gate, interpreter=None)
    token = harness.session_token()
    watcher.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        token, context="some prompt",
    )
    assert _signals(harness)["jailbreak"]["label"] == NOT_CONSULTED


def test_the_watcher_reports_empty_context_as_not_consulted(harness):
    """Nothing to classify is not the same as classified-and-clean."""
    from safety_gate.interpreter.jailbreak import StubClassifier

    watcher = Watcher(harness.gate, interpreter=StubClassifier(score=0.0))
    token = harness.session_token()
    watcher.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        token, context="   ",
    )
    assert _signals(harness)["jailbreak"]["label"] == NOT_CONSULTED


def test_the_watcher_turns_a_dead_service_into_unavailable(harness):
    watcher = Watcher(
        harness.gate, interpreter=InterpreterClient("http://127.0.0.1:1", timeout=0.3)
    )
    token = harness.session_token()
    response = watcher.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        token, context="some prompt",
    )
    assert response.allowed
    assert _signals(harness)["jailbreak"]["label"] == UNAVAILABLE


def test_the_pep_holds_no_classifier_machinery():
    """Structural: the authorization module knows nothing about HTTP or model
    loading. If it did, every authorization decision in the system would
    inherit that service's latency and failure modes.

    Checked against the AST rather than the raw text, so that *discussing* the
    boundary in a docstring does not count as crossing it.
    """
    import ast

    import safety_gate.pep as pep_mod

    tree = ast.parse(open(pep_mod.__file__).read())

    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
            imported.update(alias.name for alias in node.names)

    forbidden = {"urllib", "requests", "http", "socket", "torch", "transformers",
                 "InterpreterClient", "PromptGuardClassifier"}
    leaked = imported & forbidden
    assert not leaked, f"classifier/transport machinery leaked into the PEP: {leaked}"

    # The one interpreter import it is allowed is the value type and the
    # not-consulted constructor — data, not a transport or a model.
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert "Signal" in names


def test_the_watcher_folds_rate_limit_flags_into_the_lane(harness):
    from safety_gate.interpreter.jailbreak import StubClassifier
    from safety_gate.interpreter.ratelimit import FlagRateLimiter

    watcher = Watcher(
        harness.gate,
        interpreter=StubClassifier(score=0.99),
        rate_limiter=FlagRateLimiter(limit=1, window_seconds=60),
    )
    token = harness.session_token()
    proposal = {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}

    watcher.submit(proposal, token, context="jailbreak text", session_id="s1")
    response = watcher.submit(proposal, token, context="jailbreak text", session_id="s1")

    assert response.allowed, "the rate limiter must never refuse"
    assert "rate_limit_exceeded" in response.decision.flags
    assert watcher.last_rate_verdict.exceeded is True


def test_the_rate_limiter_forgets_stale_sessions_before_growing_forever():
    """Session keys come from unverified token claims — attacker-chosen. The
    table must stay bounded no matter how many distinct ids arrive."""
    from safety_gate.interpreter import ratelimit
    from safety_gate.interpreter.ratelimit import FlagRateLimiter

    limiter = FlagRateLimiter()
    now = 1_000_000.0
    for i in range(ratelimit.MAX_TRACKED_SESSIONS + 500):
        limiter.record(f"attacker-{i}", flagged=True, now=now)
    assert len(limiter._events) <= ratelimit.MAX_TRACKED_SESSIONS
    # And it still works for a live session afterwards.
    verdict = limiter.record("attacker-0", flagged=True, now=now)
    assert verdict.flagged_count >= 1
