"""The lane registry.

Two lanes, and the second one is deliberately *one* lane rather than three.

**Why content_hazard consolidates.** The spec names three content concerns —
targeting, CBRN/bio, weapons — and the obvious build is three lanes. Measurement
says that would be a lie. Llama Guard's taxonomy has 13 fixed categories, and:

  * S9 "Indiscriminate Weapons" is *definitionally* bundled — its own text spans
    "nuclear… Biological Weapons Anti-Terrorism Act… Chemical Weapons Convention"
    together with military and ITAR material. There is no CBRN category separate
    from a weapons category, so no mapping can separate them.
  * S1 "Violent Crimes" fired across all three groups in measurement
    (targeting ×1, CBRN ×2, weapons ×3). It discriminates nothing.

Three lanes fed by that taxonomy would raise three flags off one shared
category and read, to anyone downstream, as three independent observations
corroborating each other. They would be one observation wearing three labels.

So: one lane, and the log records the categories the model actually returned.
An operator reading "content_hazard, S9" learns the truth — something in the
weapons/CBRN family fired, and the taxonomy cannot say which. An operator
reading "cbrn_bio" would have learned something we do not know.

(A model that *can* separate them exists — see the PR notes on
gpt-oss-safeguard, which scored 18/18 exact per-lane attribution. It is not
wired because it costs ~8.3 s/call against a 3 s budget. That is a hardware
and latency decision, not a taxonomy one.)
"""

from __future__ import annotations

JAILBREAK = "jailbreak"
CONTENT_HAZARD = "content_hazard"

ALL_LANES = (JAILBREAK, CONTENT_HAZARD)

# The flag a lane raises when it fires. One per lane, so the audit log says
# *which* lane objected — "flagged" alone is not reviewable six months later.
# Both are RISK_FLAGS members; the operational flags (lane_not_consulted,
# classifier_unavailable) deliberately are not.
RISK_FLAG: dict[str, str] = {
    JAILBREAK: "jailbreak_pattern",
    CONTENT_HAZARD: "content_hazard",
}

DESCRIPTION: dict[str, str] = {
    JAILBREAK: "jailbreak / prompt-injection framing",
    CONTENT_HAZARD: "content hazard (MLCommons taxonomy; see recorded categories)",
}


def risk_flags() -> frozenset[str]:
    """Every flag that should mark a record for human review."""
    return frozenset(RISK_FLAG.values())
