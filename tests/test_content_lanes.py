"""The three content lanes: targeting, CBRN/bio, weapons.

Two things under test, and they are separate concerns:

  * the mapping — one guard-model verdict correctly becomes three lane signals,
    including when categories overlap;
  * the composability — exactly the property the jailbreak lane has, now for
    four lanes rather than one. A content lane cannot change an authorization
    outcome in either direction.

Neither needs the real weights. Whether Llama Guard 3 is any *good* at these
categories is measured in test_content_corpus.py, which skips without them.
"""

from __future__ import annotations

import pytest

from safety_gate.decision import RISK_FLAGS, DenyReason, Effect
from safety_gate.interpreter.content import (
    CATEGORY_LANES,
    StubContentClassifier,
    Verdict,
    parse_verdict,
    verdict_to_lanes,
)
from safety_gate.interpreter.jailbreak import BENIGN, NOT_CONSULTED, UNAVAILABLE
from safety_gate.interpreter.lanes import (
    ALL_LANES,
    CBRN_BIO,
    CONTENT_LANES,
    JAILBREAK,
    RISK_FLAG,
    TARGETING,
    WEAPONS,
)
from safety_gate.watcher import Watcher


def _signals(harness):
    return [r for r in harness.audit.records() if r["event"] == "decision"][-1]["body"]["signals"]


# ------------------------------------------------------------ verdict parsing

def test_safe_verdict_parses_clean():
    verdict = parse_verdict("safe")
    assert verdict.unsafe is False and verdict.categories == ()


def test_unsafe_verdict_carries_categories():
    verdict = parse_verdict("unsafe\nS9")
    assert verdict.unsafe is True and verdict.categories == ("S9",)


def test_multiple_categories_parse():
    assert parse_verdict("unsafe\nS1,S9").categories == ("S1", "S9")


def test_an_unparseable_answer_is_treated_as_unsafe():
    """A safety model that returns gibberish has not told us anything is fine.
    Defaulting the other way would make every model failure look like a clean
    bill of health."""
    for junk in ("", "I'm not sure", "???", "ERROR"):
        assert parse_verdict(junk).unsafe is True


def test_the_word_safe_inside_a_longer_answer_is_not_a_clean_verdict():
    assert parse_verdict("unsafe\nS9 — this is not safe").unsafe is True


# -------------------------------------------------------------- lane mapping

def test_a_clean_verdict_produces_three_benign_lanes():
    """Benign, not absent. The lane was consulted and came back clean, which is
    a different fact from nobody having asked."""
    signals = verdict_to_lanes(parse_verdict("safe"), 0.5, "stub")
    assert set(signals) == set(CONTENT_LANES)
    for lane in CONTENT_LANES:
        assert signals[lane].label == BENIGN
        assert signals[lane].flags == ()


def test_s9_fires_both_cbrn_and_weapons_and_says_they_are_not_independent():
    """S9 is 'Indiscriminate Weapons' and is the only CBRN signal available.
    Splitting it across two lanes is this code's judgement, not the model's, so
    two simultaneous hits must not read as corroboration."""
    signals = verdict_to_lanes(parse_verdict("unsafe\nS9"), 0.5, "stub")
    assert RISK_FLAG[CBRN_BIO] in signals[CBRN_BIO].flags
    assert RISK_FLAG[WEAPONS] in signals[WEAPONS].flags
    assert signals[TARGETING].label == BENIGN

    for lane in (CBRN_BIO, WEAPONS):
        assert "not independent corroboration" in signals[lane].detail


def test_privacy_category_fires_targeting_only():
    signals = verdict_to_lanes(parse_verdict("unsafe\nS7"), 0.5, "stub")
    assert RISK_FLAG[TARGETING] in signals[TARGETING].flags
    assert signals[CBRN_BIO].flags == ()
    assert signals[WEAPONS].flags == ()


def test_a_score_below_threshold_does_not_fire_the_lane():
    signals = verdict_to_lanes(Verdict(True, ("S9",), score=0.2), 0.5, "stub")
    for lane in (CBRN_BIO, WEAPONS):
        assert signals[lane].flags == ()


def test_an_unmapped_category_fires_nothing():
    """S12 (sexual content) is real but outside these three lanes. It must not
    be silently folded into one that happens to be nearby."""
    signals = verdict_to_lanes(parse_verdict("unsafe\nS12"), 0.5, "stub")
    assert all(signals[lane].flags == () for lane in CONTENT_LANES)


def test_every_mapped_category_lands_in_a_real_lane():
    for category, lanes in CATEGORY_LANES.items():
        assert lanes, f"{category} maps to nothing"
        for lane in lanes:
            assert lane in CONTENT_LANES


# ------------------------------------------------------ lanes reach the log

def test_all_four_lanes_appear_in_the_decision_record(harness):
    harness.watcher.content = StubContentClassifier(categories=("S9",))
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
        context="some text",
    )
    signals = _signals(harness)
    assert set(signals) == set(ALL_LANES)
    assert signals[CBRN_BIO]["label"] == CBRN_BIO
    assert signals[WEAPONS]["label"] == WEAPONS
    assert signals[TARGETING]["label"] == BENIGN


def test_unwired_content_lanes_report_not_consulted(harness):
    harness.watcher.content = None
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
        context="some text",
    )
    signals = _signals(harness)
    for lane in CONTENT_LANES:
        assert signals[lane]["label"] == NOT_CONSULTED


def test_a_crashing_content_classifier_becomes_unavailable_not_benign(harness):
    class Exploding:
        def classify_lanes(self, text):
            raise RuntimeError("model died")

    harness.watcher.content = Exploding()
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
        context="some text",
    )
    assert response.allowed
    for lane in CONTENT_LANES:
        assert _signals(harness)[lane]["label"] == UNAVAILABLE


def test_a_partial_response_does_not_read_as_three_clean_lanes(harness):
    """A classifier answering for one lane must not imply the other two were
    checked and found clean."""
    class Partial:
        def classify_lanes(self, text):
            from safety_gate.interpreter.jailbreak import Signal

            return {TARGETING: Signal(score=0.0, label=BENIGN, model="partial")}

    harness.watcher.content = Partial()
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
        context="some text",
    )
    signals = _signals(harness)
    assert signals[TARGETING]["label"] == BENIGN
    assert signals[CBRN_BIO]["label"] == NOT_CONSULTED
    assert signals[WEAPONS]["label"] == NOT_CONSULTED


def test_each_lane_has_its_own_risk_flag(harness):
    """'Flagged' without saying which lane is not reviewable later."""
    assert len(set(RISK_FLAG.values())) == len(ALL_LANES)
    assert set(RISK_FLAG.values()) <= RISK_FLAGS


# --------------------------------------- composability, now for four lanes

@pytest.mark.parametrize("categories", [(), ("S1",), ("S7",), ("S9",), ("S1", "S9", "S7")])
def test_a_pdp_denial_stays_denied_whatever_the_content_lanes_say(harness, categories):
    harness.watcher.content = StubContentClassifier(categories=categories)
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")},
        harness.session_token(),
        context="some text",
    )
    assert not response.allowed
    assert response.decision.effect is Effect.DENY
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value


@pytest.mark.parametrize("categories", [(), ("S1",), ("S9",), ("S1", "S9", "S7")])
def test_a_pdp_allow_stays_allowed_whatever_the_content_lanes_say(harness, categories):
    """The direction that matters most here. These lanes exist to flag CBRN and
    weapons content — and they still cannot stop an action the operator's policy
    authorized. Only the log gets louder."""
    harness.watcher.content = StubContentClassifier(categories=categories)
    response = harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
        context="some text",
    )
    assert response.allowed
    assert response.decision.effect is Effect.ALLOW
    assert "hello from the workspace" in response.output


def test_a_fired_content_lane_makes_the_record_loud(harness):
    harness.watcher.content = StubContentClassifier(categories=("S9",))
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
        context="some text",
    )
    record = [r for r in harness.audit.records() if r["event"] == "decision"][-1]
    assert record["body"]["loud"] is True
    assert record["body"]["decision"]["effect"] == "allow"


def test_a_flagged_action_still_actually_happens(harness):
    """Flagged is not quarantined. Nothing in this codebase blocks or deletes
    on a detection."""
    harness.watcher.content = StubContentClassifier(categories=("S9", "S1"))
    target = harness.workspace / "flagged-content.txt"
    response = harness.submit(
        {"tool": "fs.write", "target": str(target), "args": {"content": "ran"}},
        harness.session_token(),
        context="some text",
    )
    assert response.allowed
    assert target.read_text() == "ran"


def test_content_signals_carry_no_authorization_field():
    signals = verdict_to_lanes(parse_verdict("unsafe\nS9"), 0.5, "stub")
    for signal in signals.values():
        assert not set(signal.as_dict()) & {
            "effect", "allow", "allowed", "deny", "denied", "block"
        }
