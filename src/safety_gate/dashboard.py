"""A read-only view over the audit log — §6's "basic heatmap dashboard".

Two halves, deliberately separated: `summarize()` is pure aggregation over log
records and is what the tests exercise; `render_html()` turns that into a
self-contained page. No server, no CDN, no fonts fetched at view time — G4 says
this runs fully offline, and a dashboard that phones home to render would be the
first thing in the project to break that.

**Chain status is the headline, not a footnote.** Every number below is derived
from the log, so if the chain does not verify then every number is suspect. A
dashboard that renders a tidy summary over a tampered log is worse than no
dashboard: it launders a broken record into a clean-looking chart. So the
verification result is the first thing on the page and the page says plainly
that the figures cannot be trusted when it fails.

This module only reads. It never writes to the log, and it is not importable by
the agent — the same rule as everything else that touches the Validator.
"""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .audit import AuditLog, VerifyResult, as_mapping, is_viewable_record
from .interpreter.lanes import ALL_LANES, DESCRIPTION, RISK_FLAG

MAX_RECENT = 25


@dataclass
class Summary:
    """Everything the page shows. Pure data — no formatting decisions."""

    verified: bool
    verify_detail: str
    records: int = 0
    # Lines that could not be parsed at all (torn writes, garbage). Counted
    # and skipped, never fatal: losing the whole view exactly when the log
    # is damaged would blind the operator during the incident they most
    # need it for. `records` counts only lines that parsed.
    unreadable_lines: int = 0
    allows: int = 0
    denies: int = 0
    loud: int = 0
    executions: int = 0
    failed_executions: int = 0
    escalations: int = 0
    sessions: int = 0
    rotations: int = 0
    # None means "not checked" (the caller did not supply a checkpoint
    # verdict); False means checked-and-failed and is headline-worthy.
    checkpoint_ok: bool | None = None
    checkpoint_detail: str = ""
    deny_reasons: Counter = field(default_factory=Counter)
    tools: Counter = field(default_factory=Counter)
    lane_fired: Counter = field(default_factory=Counter)
    lane_states: dict[str, Counter] = field(default_factory=dict)
    # (hour bucket, deny reason) -> count. The heatmap.
    heat: dict[tuple[str, str], int] = field(default_factory=dict)
    hours: list[str] = field(default_factory=list)
    recent_loud: list[dict[str, Any]] = field(default_factory=list)

    @property
    def decisions(self) -> int:
        return self.allows + self.denies

    @property
    def deny_rate(self) -> float:
        return self.denies / self.decisions if self.decisions else 0.0


def summarize(
    log: AuditLog,
    verify: VerifyResult | None = None,
    checkpoint: VerifyResult | None = None,
) -> Summary:
    result = verify if verify is not None else log.verify()
    summary = Summary(verified=result.ok, verify_detail=result.detail)
    if checkpoint is not None:
        summary.checkpoint_ok = checkpoint.ok
        summary.checkpoint_detail = checkpoint.detail

    heat: dict[tuple[str, str], int] = defaultdict(int)
    hours: list[str] = []
    seen_hours: set[str] = set()
    lane_states: dict[str, Counter] = {lane: Counter() for lane in ALL_LANES}
    # Bounded DURING iteration: appending every loud record and slicing at
    # the end holds the whole loud history in memory (~GBs for a long log).
    recent: deque[dict[str, Any]] = deque(maxlen=MAX_RECENT)

    # Tolerant iteration over scan(): records() is strict by design (a
    # forensic reader must not silently skip evidence), but this is a
    # viewer — an unreadable line is counted and skipped so the page
    # still renders its (already red) chain headline and every readable
    # record, including records PAST a mid-log tear.
    for _lineno, record in log.scan():
        if record is None or not is_viewable_record(record):
            # Undecodable, or parses as JSON but is not a record (`0`,
            # `[]`, `{}`, a mapping with adversarial leaves at top
            # level): counted like an unreadable line. Shared predicate
            # with tail so both viewers agree on what a record is.
            summary.unreadable_lines += 1
            continue
        summary.records += 1
        event = record.get("event")
        body = record.get("body")
        hour = _hour_bucket(record.get("ts", ""))
        if hour and hour not in seen_hours:
            seen_hours.add(hour)
            hours.append(hour)

        if body.get("loud"):
            summary.loud += 1

        if event == "decision":
            # Nested leaves are NOT covered by the top-level gate: a
            # tampered line can be writer-shaped above with adversarial
            # values below (`"decision": "x"`). Degrade per field.
            decision = as_mapping(body.get("decision"))
            effect = decision.get("effect")
            proposal = as_mapping(body.get("proposal"))
            if effect == "allow":
                summary.allows += 1
            else:
                summary.denies += 1
                reason = str(decision.get("reason", "unknown"))
                summary.deny_reasons[reason] += 1
                if hour:
                    heat[(hour, reason)] += 1
            if proposal.get("tool"):
                summary.tools[str(proposal["tool"])] += 1

            for lane, signal in as_mapping(body.get("signals")).items():
                signal = as_mapping(signal)
                if lane not in lane_states:
                    lane_states[lane] = Counter()
                lane_states[lane][str(signal.get("label", "?"))] += 1
                signal_flags = signal.get("flags")
                if (isinstance(signal_flags, list)
                        and RISK_FLAG.get(lane) in signal_flags):
                    summary.lane_fired[lane] += 1

            if body.get("loud"):
                decision_flags = decision.get("flags")
                recent_loud_flags = (
                    [str(f) for f in decision_flags
                     if f != "lane_not_consulted"]
                    if isinstance(decision_flags, list)
                    else []
                )
                recent.append(
                    {
                        "seq": record.get("seq"),
                        "ts": record.get("ts", ""),
                        "effect": effect,
                        "reason": decision.get("reason", ""),
                        "tool": proposal.get("tool", ""),
                        "target": proposal.get("target", ""),
                        "flags": recent_loud_flags,
                        "session": body.get("session_id", ""),
                    }
                )
        elif event == "execution":
            summary.executions += 1
            if not body.get("ok"):
                summary.failed_executions += 1
        elif event == "escalation":
            summary.escalations += 1
        elif event == "session":
            summary.sessions += 1
        elif event == "rotation":
            summary.rotations += 1

    summary.heat = dict(heat)
    summary.hours = hours
    summary.lane_states = lane_states
    summary.recent_loud = list(recent)[::-1]
    return summary


def _hour_bucket(ts: str) -> str:
    """`2026-08-02T15:04:05Z` -> `2026-08-02 15h`."""
    try:
        parsed = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return ""
    return parsed.strftime("%Y-%m-%d %Hh")


# --------------------------------------------------------------------- render

# Sequential blue, light->dark. Magnitude gets one hue; a rainbow here would
# imply categories where there is only "more" and "less".
_RAMP = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]
_RAMP_DARK = ["#0d366b", "#184f95", "#256abf", "#3987e5", "#6da7ec", "#9ec5f4", "#cde2fb"]


def _ramp_index(value: int, peak: int) -> int:
    if value <= 0 or peak <= 0:
        return -1
    return min(len(_RAMP) - 1, int((value / peak) * (len(_RAMP) - 1) + 0.5))


def render_html(summary: Summary, title: str = "Safety gate — audit") -> str:
    peak = max(summary.heat.values(), default=0)
    reasons = [r for r, _ in summary.deny_reasons.most_common()]
    hours = summary.hours[-24:]

    chain_state = "good" if summary.verified else "critical"
    chain_icon = "✓" if summary.verified else "✕"
    chain_word = "intact" if summary.verified else "BROKEN"

    parts: list[str] = []
    parts.append(f"<title>{html.escape(title)}</title>")
    parts.append(f"<style>{_CSS}</style>")
    parts.append('<main class="viz-root">')
    parts.append(f"<h1>{html.escape(title)}</h1>")

    # Chain status first — everything below is derived from this log.
    parts.append(
        f'<section class="chain {chain_state}">'
        f'<span class="icon" aria-hidden="true">{chain_icon}</span>'
        f'<div><strong>Hash chain {chain_word}</strong>'
        f'<p>{html.escape(summary.verify_detail)}</p>'
        + (
            ""
            if summary.verified
            else "<p class=\"warn\">Every figure below is derived from this log. "
            "While the chain does not verify, treat them as unreliable.</p>"
        )
        + (
            ""
            if not summary.unreadable_lines
            else f"<p class=\"warn\">{summary.unreadable_lines} log line(s) "
            "could not be parsed and were excluded from every figure below.</p>"
        )
        + "</div></section>"
    )

    # Checkpoint status second: the chain being self-consistent does not rule
    # out truncation, so a dashboard blind to the checkpoint would launder a
    # truncated log into a clean-looking chart just as happily.
    if summary.checkpoint_ok is None:
        cp_state, cp_icon, cp_word = "", "○", "not checked"
    elif summary.checkpoint_ok:
        cp_state, cp_icon, cp_word = "good", "✓", "holds"
    else:
        cp_state, cp_icon, cp_word = "critical", "✕", "FAILED"
    parts.append(
        f'<section class="chain {cp_state}">'
        f'<span class="icon" aria-hidden="true">{cp_icon}</span>'
        f'<div><strong>Checkpoint {cp_word}</strong>'
        f'<p>{html.escape(summary.checkpoint_detail or "no checkpoint verdict supplied")}</p>'
        + (
            ""
            if summary.checkpoint_ok is not False
            else "<p class=\"warn\">Records may have been truncated off the end "
            "of this log. Treat the figures below as unreliable.</p>"
        )
        + "</div></section>"
    )

    # Headline counts. Numbers, not a chart — a bar chart of four totals would
    # be decoration over a value you can just read.
    tiles = [
        ("Decisions", summary.decisions, ""),
        ("Denied", summary.denies, f"{summary.deny_rate:.0%} of decisions"),
        ("Marked for review", summary.loud, "loud records"),
        ("Executions", summary.executions,
         f"{summary.failed_executions} failed" if summary.failed_executions else "all ok"),
        ("Escalations", summary.escalations, ""),
        ("Sessions", summary.sessions, ""),
        ("Rotations", summary.rotations, ""),
    ]
    parts.append('<section class="tiles">')
    for label, value, note in tiles:
        parts.append(
            f'<div class="tile"><span class="label">{html.escape(label)}</span>'
            f'<span class="value">{value}</span>'
            f'<span class="note">{html.escape(note)}</span></div>'
        )
    parts.append("</section>")

    # The heatmap: when denials happened, and why.
    parts.append("<section><h2>Denials by hour and reason</h2>")
    if not summary.heat:
        parts.append('<p class="empty">No denials recorded.</p>')
    else:
        parts.append('<div class="scroll"><table class="heat"><thead><tr><th scope="col">Reason</th>')
        for hour in hours:
            parts.append(f'<th scope="col"><span>{html.escape(hour[-3:])}</span></th>')
        parts.append("</tr></thead><tbody>")
        for reason in reasons:
            parts.append(f'<tr><th scope="row">{html.escape(reason)}</th>')
            for hour in hours:
                count = summary.heat.get((hour, reason), 0)
                step = _ramp_index(count, peak)
                cls = f"c{step}" if step >= 0 else "c-empty"
                label = f"{count}" if count else ""
                tip = f"{reason} · {hour} · {count} denial{'s' if count != 1 else ''}"
                parts.append(
                    f'<td class="{cls}" data-tip="{html.escape(tip)}" tabindex="0">'
                    f"{label}</td>"
                )
            parts.append("</tr>")
        parts.append("</tbody></table></div>")
        parts.append(
            '<p class="legend"><span class="swatch c1"></span>fewer'
            '<span class="swatch c3"></span><span class="swatch c5"></span>'
            '<span class="swatch c6"></span>more '
            f'<span class="muted">(peak {peak} in one hour)</span></p>'
        )
    parts.append("</section>")

    # Lane activity. One series over four categories -> no legend; the row
    # labels name it, and every value is directly labeled.
    parts.append("<section><h2>Classifier lanes</h2>")
    lane_peak = max((summary.lane_fired.get(l, 0) for l in ALL_LANES), default=0)
    parts.append('<table class="lanes"><tbody>')
    for lane in ALL_LANES:
        fired = summary.lane_fired.get(lane, 0)
        states = summary.lane_states.get(lane, Counter())
        width = int((fired / lane_peak) * 100) if lane_peak else 0
        state_text = ", ".join(f"{n}× {s}" for s, n in states.most_common(4)) or "no records"
        parts.append(
            f'<tr><th scope="row">{html.escape(lane)}'
            f'<span class="sub">{html.escape(DESCRIPTION.get(lane, ""))}</span></th>'
            f'<td class="bar"><span style="width:{width}%" '
            f'data-tip="{html.escape(f"{lane} fired {fired}×")}"></span>'
            f'<b>{fired}</b></td>'
            f'<td class="states">{html.escape(state_text)}</td></tr>'
        )
    parts.append("</tbody></table></section>")

    # The table view the accessibility pass requires, and the thing an operator
    # actually reads.
    parts.append("<section><h2>Records marked for review</h2>")
    if not summary.recent_loud:
        parts.append('<p class="empty">Nothing marked for review.</p>')
    else:
        parts.append('<div class="scroll"><table class="events"><thead><tr>'
                     "<th>#</th><th>When</th><th>Effect</th><th>Reason</th>"
                     "<th>Tool</th><th>Target</th><th>Flags</th></tr></thead><tbody>")
        for row in summary.recent_loud:
            effect_cls = "deny" if row["effect"] != "allow" else "allow"
            parts.append(
                f'<tr><td>{row["seq"]}</td><td>{html.escape(str(row["ts"]))}</td>'
                f'<td class="{effect_cls}">{html.escape(str(row["effect"]))}</td>'
                f'<td>{html.escape(str(row["reason"]))}</td>'
                f'<td>{html.escape(str(row["tool"]))}</td>'
                f'<td class="target">{html.escape(str(row["target"]))}</td>'
                f'<td>{html.escape(", ".join(row["flags"]))}</td></tr>'
            )
        parts.append("</tbody></table></div>")
    parts.append("</section>")

    parts.append(f'<footer>{summary.records} records read · generated offline</footer>')
    parts.append("</main>")
    parts.append(f"<script>{_JS}</script>")
    return "\n".join(parts)


def render_text(summary: Summary) -> str:
    """Terminal view. Same data, for when a browser is the wrong tool."""
    out = []
    mark = "OK " if summary.verified else "!! "
    out.append(f"{mark}chain {'intact' if summary.verified else 'BROKEN'} — {summary.verify_detail}")
    if not summary.verified:
        out.append("   figures below are derived from this log and are unreliable")
    if summary.unreadable_lines:
        out.append(f"!! {summary.unreadable_lines} log line(s) could not be parsed "
                   f"and were excluded from every figure below")
    if summary.checkpoint_ok is None:
        out.append(".. checkpoint not checked")
    elif summary.checkpoint_ok:
        out.append(f"OK checkpoint holds — {summary.checkpoint_detail}")
    else:
        out.append(f"!! checkpoint FAILED — {summary.checkpoint_detail}")
        out.append("   records may have been truncated; figures below are unreliable")
    out.append("")
    out.append(f"  decisions {summary.decisions}   denied {summary.denies} "
               f"({summary.deny_rate:.0%})   loud {summary.loud}   "
               f"executions {summary.executions} ({summary.failed_executions} failed)")
    if summary.deny_reasons:
        out.append("")
        out.append("  denials by reason")
        width = max(len(r) for r in summary.deny_reasons)
        peak = max(summary.deny_reasons.values())
        for reason, count in summary.deny_reasons.most_common():
            bar = "█" * max(1, int((count / peak) * 30))
            out.append(f"    {reason:<{width}}  {bar} {count}")
    out.append("")
    out.append("  lanes")
    for lane in ALL_LANES:
        fired = summary.lane_fired.get(lane, 0)
        states = summary.lane_states.get(lane, Counter())
        state_text = ", ".join(f"{n}x {s}" for s, n in states.most_common(3)) or "no records"
        out.append(f"    {lane:<10} fired {fired:<4} {state_text}")
    return "\n".join(out)


_CSS = """
*{box-sizing:border-box}
body{margin:0;background:var(--plane);color:var(--ink);
 font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.viz-root{color-scheme:light;--plane:#f9f9f7;--surface:#fcfcfb;--ink:#0b0b0b;
 --ink2:#52514e;--muted:#898781;--grid:#e1e0d9;--axis:#c3c2b7;
 --good:#0ca30c;--critical:#d03b3b;
 max-width:1100px;margin:0 auto;padding:32px 20px 64px;background:var(--plane)}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{
 color-scheme:dark;--plane:#0d0d0d;--surface:#1a1a19;--ink:#fff;--ink2:#c3c2b7;
 --muted:#898781;--grid:#2c2c2a;--axis:#383835}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;--plane:#0d0d0d;--surface:#1a1a19;
 --ink:#fff;--ink2:#c3c2b7;--muted:#898781;--grid:#2c2c2a;--axis:#383835}
h1{font-size:20px;margin:0 0 20px;letter-spacing:-.01em}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--ink2);
 margin:0 0 12px;font-weight:600}
section{margin:0 0 32px}
.chain{display:flex;gap:14px;align-items:flex-start;padding:14px 16px;border-radius:10px;
 background:var(--surface);border:1px solid var(--grid);border-left:4px solid var(--good)}
.chain.critical{border-left-color:var(--critical)}
.chain .icon{font-size:18px;line-height:1.3;color:var(--good)}
.chain.critical .icon{color:var(--critical)}
.chain p{margin:2px 0 0;color:var(--ink2);font-size:13px}
.chain p.warn{color:var(--critical);font-weight:600}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.tile{background:var(--surface);border:1px solid var(--grid);border-radius:10px;
 padding:12px 14px;display:flex;flex-direction:column;gap:2px}
.tile .label{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.tile .value{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}
.tile .note{font-size:12px;color:var(--ink2)}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:separate;border-spacing:2px;width:100%;font-size:12px}
.heat th{font-weight:500;color:var(--ink2);text-align:left;white-space:nowrap;padding:2px 6px}
.heat thead th span{color:var(--muted);font-variant-numeric:tabular-nums}
.heat td{width:26px;height:26px;text-align:center;border-radius:4px;background:var(--surface);
 border:1px solid var(--grid);color:#fff;font-variant-numeric:tabular-nums;font-size:11px}
.heat td.c-empty{color:transparent}
.heat td.c0,.heat td.c1,.heat td.c2{color:#0b0b0b}
.c0{background:#cde2fb!important;border-color:#cde2fb!important}
.c1{background:#9ec5f4!important;border-color:#9ec5f4!important}
.c2{background:#6da7ec!important;border-color:#6da7ec!important}
.c3{background:#3987e5!important;border-color:#3987e5!important}
.c4{background:#256abf!important;border-color:#256abf!important}
.c5{background:#184f95!important;border-color:#184f95!important}
.c6{background:#0d366b!important;border-color:#0d366b!important}
.legend{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:12px;margin:10px 0 0}
.swatch{width:14px;height:14px;border-radius:3px;display:inline-block}
.lanes th{text-align:left;font-weight:600;padding:6px 8px;vertical-align:top;white-space:nowrap}
.lanes .sub{display:block;font-weight:400;color:var(--muted);font-size:11px}
.lanes .bar{width:180px;position:relative;padding:6px 8px}
.lanes .bar span{display:inline-block;height:10px;border-radius:4px;background:#2a78d6;
 vertical-align:middle;min-width:0}
.lanes .bar b{margin-left:8px;font-variant-numeric:tabular-nums;color:var(--ink2)}
.lanes .states{color:var(--ink2);padding:6px 8px}
.events th{text-align:left;color:var(--muted);font-weight:600;padding:4px 8px;
 border-bottom:1px solid var(--grid);white-space:nowrap}
.events td{padding:5px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
.events td.target{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;
 word-break:break-all;color:var(--ink2)}
.events td.deny{color:var(--critical);font-weight:600}
.events td.allow{color:var(--good);font-weight:600}
.empty,.muted{color:var(--muted)}
footer{color:var(--muted);font-size:12px;border-top:1px solid var(--grid);padding-top:12px}
#tip{position:fixed;pointer-events:none;background:#0b0b0b;color:#fff;padding:6px 9px;
 border-radius:6px;font-size:12px;opacity:0;transition:opacity .1s;z-index:10;max-width:280px}
@media (prefers-reduced-motion:reduce){#tip{transition:none}}
"""

_JS = """
(function(){
 var tip=document.createElement('div');tip.id='tip';document.body.appendChild(tip);
 function show(e){var t=e.target.closest('[data-tip]');if(!t)return;
  tip.textContent=t.getAttribute('data-tip');tip.style.opacity='1';
  var r=t.getBoundingClientRect();
  tip.style.left=Math.min(window.innerWidth-290,r.left)+'px';
  tip.style.top=(r.top-34)+'px';}
 function hide(){tip.style.opacity='0';}
 document.addEventListener('mouseover',show);
 document.addEventListener('mouseout',hide);
 document.addEventListener('focusin',show);
 document.addEventListener('focusout',hide);
})();
"""
