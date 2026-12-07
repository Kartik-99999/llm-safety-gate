"""The Validator view.

Tests the aggregation, not the pixels. The one visual property that *is* a
correctness property gets tested: a dashboard rendered over a log whose chain
does not verify has to say so, loudly, rather than presenting tidy figures
derived from a record that has been altered.
"""

from __future__ import annotations

import json

import pytest

from safety_gate.dashboard import (
    Summary,
    _hour_bucket,
    _ramp_index,
    render_html,
    render_text,
    summarize,
)
from safety_gate.interpreter.content import StubContentClassifier
from safety_gate.interpreter.lanes import ALL_LANES, CONTENT_HAZARD, JAILBREAK

from conftest import ALLOWED_BIN


def _busy(harness):
    """A log with allows, denies, an escalation and a fired lane."""
    token = harness.session_token()
    harness.submit(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    harness.submit(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    harness.submit({"tool": "fs.read", "target": "relative.txt"}, token)
    harness.watcher.content = StubContentClassifier(categories=("S9",))
    harness.submit(
        {"tool": "fs.write", "target": str(harness.workspace / "x.txt"),
         "args": {"content": "hi"}},
        token, context="some text",
    )
    return summarize(harness.audit)


# ------------------------------------------------------------- aggregation

def test_counts_allows_and_denies(harness):
    summary = _busy(harness)
    assert summary.allows == 2
    assert summary.denies == 2
    assert summary.decisions == 4
    assert summary.deny_rate == pytest.approx(0.5)


def test_counts_denials_by_reason(harness):
    summary = _busy(harness)
    assert summary.deny_reasons["no_policy_rule"] == 1
    assert summary.deny_reasons["normalization_failed"] == 1


def test_counts_executions_and_escalations(harness):
    summary = _busy(harness)
    assert summary.executions == 2          # the two allows actually ran
    assert summary.escalations >= 1         # the out-of-policy read opened one


def test_tracks_lane_firing(harness):
    summary = _busy(harness)
    assert summary.lane_fired[CONTENT_HAZARD] == 1
    assert summary.lane_fired.get(JAILBREAK, 0) == 0


def test_tracks_lane_states_including_not_consulted(harness):
    """The three-state distinction has to survive into the dashboard, or the
    view quietly re-merges what the log worked to keep apart."""
    summary = _busy(harness)
    assert summary.lane_states[JAILBREAK]["not_consulted"] >= 1
    assert summary.lane_states[CONTENT_HAZARD][CONTENT_HAZARD] == 1


def test_heatmap_buckets_denials_by_hour_and_reason(harness):
    summary = _busy(harness)
    assert summary.heat, "no heat cells produced"
    for (hour, reason), count in summary.heat.items():
        assert hour and reason and count > 0
    assert sum(summary.heat.values()) == summary.denies


def test_recent_loud_lists_denials_and_flagged_allows(harness):
    summary = _busy(harness)
    reasons = {row["reason"] for row in summary.recent_loud}
    assert "no_policy_rule" in reasons
    # The flagged-but-allowed write is loud too — that is the middle rung.
    assert any(row["effect"] == "allow" for row in summary.recent_loud)


def test_not_consulted_is_not_listed_as_a_flag_worth_reading(harness):
    """Operational noise must not fill the review list's flag column."""
    summary = _busy(harness)
    for row in summary.recent_loud:
        assert "lane_not_consulted" not in row["flags"]


def test_an_empty_log_summarizes_without_error(harness):
    summary = summarize(harness.audit)
    assert summary.records == 0 and summary.decisions == 0
    assert summary.verified is True
    render_html(summary)
    render_text(summary)


# ------------------------------------------------- chain status is the headline

def test_a_broken_chain_is_reported_as_broken(harness):
    _busy(harness)
    lines = harness.audit.path.read_text().splitlines()

    # Rewrite a *denial* into an allow — the edit someone covering their tracks
    # would actually make. (Flipping an allow to "allow" would be a no-op and
    # would leave the hash valid, proving nothing.)
    for index, line in enumerate(lines):
        record = json.loads(line)
        if record.get("event") == "decision" and record["body"]["decision"]["effect"] == "deny":
            record["body"]["decision"]["effect"] = "allow"
            lines[index] = json.dumps(record, sort_keys=True, separators=(",", ":"))
            break
    else:
        pytest.fail("no denial in the log to tamper with")
    harness.audit.path.write_text("\n".join(lines) + "\n")

    summary = summarize(harness.audit)
    assert summary.verified is False

    page = render_html(summary)
    assert "BROKEN" in page
    assert "treat them as unreliable" in page
    assert "critical" in page

    text = render_text(summary)
    assert "BROKEN" in text and "unreliable" in text


def test_a_verified_chain_is_reported_as_intact(harness):
    summary = _busy(harness)
    assert summary.verified is True
    page = render_html(summary)
    assert "intact" in page
    assert "treat them as unreliable" not in page


def test_the_dashboard_never_writes_to_the_log(harness):
    """It is a reader. If it could write, it would be another author of the
    record the PEP is supposed to be the sole author of."""
    _busy(harness)
    before = harness.audit.path.read_bytes()
    summarize(harness.audit)
    render_html(summarize(harness.audit))
    assert harness.audit.path.read_bytes() == before


# ----------------------------------------------------------------- rendering

def test_the_page_is_self_contained(harness):
    """G4: runs fully offline. A dashboard that fetches a CDN at view time
    would be the first thing here to break that."""
    page = render_html(_busy(harness))
    for marker in ("http://", "https://", "//cdn", "<link", "@import"):
        assert marker not in page, f"external reference {marker!r} in the page"


def test_the_page_supports_both_themes(harness):
    page = render_html(_busy(harness))
    assert "prefers-color-scheme:dark" in page
    assert 'data-theme="dark"' in page


def test_every_lane_appears_even_when_silent(harness):
    page = render_html(_busy(harness))
    for lane in ALL_LANES:
        assert lane in page


def test_wide_content_scrolls_in_its_own_container(harness):
    page = render_html(_busy(harness))
    assert 'class="scroll"' in page
    assert "overflow-x:auto" in page


def test_heat_cells_carry_a_hover_label(harness):
    page = render_html(_busy(harness))
    assert "data-tip=" in page


def test_ramp_index_is_monotonic_and_bounded():
    assert _ramp_index(0, 10) == -1          # nothing is not the lightest step
    assert _ramp_index(1, 10) >= 0
    assert _ramp_index(10, 10) == 6
    assert _ramp_index(5, 10) < _ramp_index(9, 10)


def test_hour_bucket_parses_audit_timestamps():
    assert _hour_bucket("2026-08-02T15:04:05Z") == "2026-08-02 15h"
    assert _hour_bucket("nonsense") == ""


def test_html_escapes_hostile_content(harness):
    """Targets come from model output. A path containing markup must not become
    markup in the operator's browser."""
    token = harness.session_token()
    harness.submit(
        {"tool": "fs.read", "target": "/tmp/<script>alert(1)</script>.txt"}, token
    )
    page = render_html(summarize(harness.audit))
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_a_failed_checkpoint_is_headline_not_footnote(harness):
    """The dashboard used to be blind to checkpoints: a truncated log with a
    self-consistent chain rendered as a clean bill of health."""
    from safety_gate.audit import VerifyResult

    summary = summarize(
        harness.audit,
        checkpoint=VerifyResult(False, 0, None, "no checkpoint recorded"),
    )
    assert summary.checkpoint_ok is False
    page = render_html(summary)
    assert "Checkpoint FAILED" in page
    assert "truncated" in page
    text = render_text(summary)
    assert "checkpoint FAILED" in text


def test_a_holding_checkpoint_renders_quietly(harness):
    from safety_gate.audit import VerifyResult

    summary = summarize(
        harness.audit,
        checkpoint=VerifyResult(True, 3, None, "checkpoint at record 3 holds"),
    )
    assert summary.checkpoint_ok is True
    assert "Checkpoint holds" in render_html(summary)
    assert "checkpoint holds" in render_text(summary)


def test_rotations_are_counted(harness):
    from safety_gate.audit import EVENT_ROTATION

    harness.audit.append(EVENT_ROTATION, {"prev_file": "audit-old.log"})
    summary = summarize(harness.audit)
    assert summary.rotations == 1
    assert "Rotations" in render_html(summary)
