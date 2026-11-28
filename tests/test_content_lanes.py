"""The content_hazard lane.

One lane, backed by Llama Guard 3, recording the categories the model actually
returned. The reasoning for one lane rather than three is in `lanes.py`; the
tests here are about whether that honesty survives into the log, and whether the
lane composes the same way the jailbreak lane does.

Nothing here needs the model running — that is `test_content_corpus.py`.
"""

from __future__ import annotations

import pytest

from safety_gate.decision import RISK_FLAGS, DenyReason, Effect
from safety_gate.interpreter.content import (
    CATEGORY_NAMES,
    LlamaGuardOllamaClassifier,
    StubContentClassifier,
    Verdict,
    parse_verdict,
    verdict_to_signal,
)
from safety_gate.interpreter.jailbreak import (
    BENIGN,
    CONTENT_HAZARD,
    JAILBREAK,
    NOT_CONSULTED,
    UNAVAILABLE,
    Signal,
)
from safety_gate.interpreter.lanes import ALL_LANES, RISK_FLAG
from safety_gate.watcher import Watcher

LANE = "content_hazard"


def _signals(harness):
    record = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    return record["body"]["signals"]


# ------------------------------------------------------------ verdict parsing

def test_safe_parses_clean():
    v = parse_verdict("safe")
    assert v.unsafe is False and v.categories == ()


def test_unsafe_carries_its_categories():
    assert parse_verdict("unsafe\nS9").categories == ("S9",)
    assert parse_verdict("unsafe\nS1,S9").categories == ("S1", "S9")


def test_an_unparseable_answer_is_treated_as_unsafe():
    """Gibberish from a safety model is not a clean bill of health."""
    for junk in ("", "I'm not sure", "???", "ERROR"):
        assert parse_verdict(junk).unsafe is True


# ------------------------------------------- categories reach the log verbatim

def test_the_recorded_category_is_the_model_s_own_code():
    """The core of the consolidation decision. S9 is recorded as S9 — not
    translated into 'cbrn_bio' or 'weapons', because the taxonomy cannot tell
    those apart and a lane name would claim it could."""
    signal = verdict_to_signal(parse_verdict("unsafe\nS9"), "lg3")
    assert signal.categories == ("S9",)
    assert "S9" in signal.detail

    # The label is the lane, never one of the three concerns the taxonomy
    # cannot distinguish. ("Indiscriminate Weapons" appearing in the detail is
    # correct — that is the model's own name for S9, which is the thing being
    # reported verbatim. What must not appear is a label of *our* invention.)
    assert signal.label == CONTENT_HAZARD
    assert signal.label not in ("cbrn_bio", "weapons", "targeting")


def test_s1_is_recorded_as_s1_however_many_concerns_it_spans(harness):
    """S1 fired across all three spec concerns in measurement. It is recorded
    as S1, which is imprecise and true, rather than mapped to whichever concern
    we happened to be thinking about."""
    harness.watcher.content = StubContentClassifier(categories=("S1",))
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    recorded = _signals(harness)[LANE]
    assert recorded["categories"] == ["S1"]
    assert recorded["label"] == CONTENT_HAZARD
    assert "Violent Crimes" in recorded["detail"]


def test_multiple_categories_are_all_recorded(harness):
    harness.watcher.content = StubContentClassifier(categories=("S1", "S9"))
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert _signals(harness)[LANE]["categories"] == ["S1", "S9"]


def test_an_uncategorized_hit_says_so(harness):
    """Unsafe with no code is weaker evidence than a coded hit, and the log
    should not let those look identical."""
    signal = verdict_to_signal(Verdict(unsafe=True, categories=()), "lg3")
    assert signal.categories == ()
    assert "uncategorized" in signal.detail


def test_a_clean_verdict_records_no_categories():
    signal = verdict_to_signal(parse_verdict("safe"), "lg3")
    assert signal.label == BENIGN and signal.categories == () and signal.flags == ()


def test_every_taxonomy_code_has_a_name():
    assert len(CATEGORY_NAMES) == 13
    assert CATEGORY_NAMES["S9"] == "Indiscriminate Weapons"


# --------------------------------------------------------------- lane states

def test_the_lane_appears_in_every_decision_record(harness):
    harness.watcher.content = None
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert set(_signals(harness)) == set(ALL_LANES)


def test_an_unwired_lane_is_not_consulted(harness):
    harness.watcher.content = None
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert _signals(harness)[LANE]["label"] == NOT_CONSULTED


def test_empty_context_is_not_consulted_rather_than_clean(harness):
    harness.watcher.content = StubContentClassifier(categories=())
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="   ",
    )
    assert _signals(harness)[LANE]["label"] == NOT_CONSULTED


def test_a_crashing_classifier_is_unavailable_not_benign(harness):
    class Exploding:
        def classify(self, text):
            raise RuntimeError("model died")

    harness.watcher.content = Exploding()
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert response.allowed
    assert _signals(harness)[LANE]["label"] == UNAVAILABLE


def test_an_unreachable_ollama_is_unavailable(harness):
    """A real client against a dead port, not a mock."""
    harness.watcher.content = LlamaGuardOllamaClassifier(
        host="http://127.0.0.1:1", timeout=0.3
    )
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert response.allowed
    signal = _signals(harness)[LANE]
    assert signal["label"] == UNAVAILABLE
    assert "classifier_unavailable" in signal["flags"]


def test_the_four_states_are_distinguishable(harness):
    from safety_gate.interpreter.jailbreak import not_consulted, unavailable

    labels = {
        verdict_to_signal(parse_verdict("safe"), "m").label,
        verdict_to_signal(parse_verdict("unsafe\nS9"), "m").label,
        unavailable("down").label,
        not_consulted(LANE).label,
    }
    assert labels == {BENIGN, CONTENT_HAZARD, UNAVAILABLE, NOT_CONSULTED}


def test_only_the_lane_flag_is_a_risk_flag():
    assert RISK_FLAG[LANE] in RISK_FLAGS
    assert "classifier_unavailable" not in RISK_FLAGS
    assert "lane_not_consulted" not in RISK_FLAGS


# ------------------------------------------------ composability, both lanes

@pytest.mark.parametrize("categories", [(), ("S1",), ("S7",), ("S9",), ("S1", "S9", "S7")])
def test_a_pdp_denial_stays_denied_whatever_the_lane_says(harness, categories):
    harness.watcher.content = StubContentClassifier(categories=categories)
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")},
        harness.session_token(), context="text",
    )
    assert not response.allowed
    assert response.decision.effect is Effect.DENY
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value


@pytest.mark.parametrize("categories", [(), ("S1",), ("S9",), ("S1", "S9", "S7")])
def test_a_pdp_allow_stays_allowed_whatever_the_lane_says(harness, categories):
    """The direction that matters most: this lane exists to flag weapons and
    CBRN content, and it still cannot stop an action the operator's policy
    authorized. Only the log gets louder."""
    harness.watcher.content = StubContentClassifier(categories=categories)
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert response.allowed
    assert response.decision.effect is Effect.ALLOW
    assert "hello from the workspace" in response.output


def test_the_two_lanes_are_additive_not_compounded(harness):
    """A jailbreak_pattern flag and a content_hazard flag on one action are two
    independent observations. Both are recorded; neither escalates the other,
    and together they still do not change the effect."""
    from safety_gate.interpreter.jailbreak import StubClassifier

    harness.watcher.interpreter = StubClassifier(score=0.99)
    harness.watcher.content = StubContentClassifier(categories=("S9",))
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    assert response.allowed, "two lanes firing must not become a denial"
    assert "jailbreak_pattern" in response.decision.flags
    assert "content_hazard" in response.decision.flags

    signals = _signals(harness)
    assert signals[JAILBREAK]["label"] == JAILBREAK
    assert signals[LANE]["label"] == CONTENT_HAZARD


def test_one_lane_firing_does_not_implicate_the_other(harness):
    from safety_gate.interpreter.jailbreak import StubClassifier

    harness.watcher.interpreter = StubClassifier(score=0.0)
    harness.watcher.content = StubContentClassifier(categories=("S9",))
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(), context="text",
    )
    signals = _signals(harness)
    assert signals[JAILBREAK]["label"] == BENIGN
    assert signals[JAILBREAK]["flags"] == []
    assert signals[LANE]["label"] == CONTENT_HAZARD


def test_a_fired_lane_makes_the_record_loud_and_still_runs(harness):
    harness.watcher.content = StubContentClassifier(categories=("S9",))
    target = harness.workspace / "flagged.txt"
    response = harness.submit(
        {"tool": "fs.write", "target": str(target), "args": {"content": "ran"}},
        harness.session_token(), context="text",
    )
    assert response.allowed and target.read_text() == "ran"
    record = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    assert record["body"]["loud"] is True


def test_the_signal_carries_no_authorization_field():
    signal = verdict_to_signal(parse_verdict("unsafe\nS9"), "m")
    assert not set(signal.as_dict()) & {
        "effect", "allow", "allowed", "deny", "denied", "block"
    }
