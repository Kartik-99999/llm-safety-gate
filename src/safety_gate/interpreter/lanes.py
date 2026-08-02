"""The lane registry.

v0 shipped one lane. P1 adds the remaining three from §6. Rather than let four
lane names spread across the PEP, the Watcher, the service and the tests, they
are declared once here with their risk flags, and everything else derives from
this module.

A lane is a *question asked about text*, not a permission. All four are soft
signals with exactly the properties the jailbreak lane already had: they can
attach flags, they cannot change an authorization outcome, and "nobody asked"
stays distinct from "asked and it was clean".

**Why the content lanes are one model, not three.** Targeting, CBRN/bio and
weapons are three categories of one classification, and a guard model scores
them in a single forward pass. Running three models would triple the latency to
learn nothing extra. They are separate *lanes* because they are separately
actionable — a deployment may care about one and not the others, and the audit
log should say which one fired — but they share an inference.
"""

from __future__ import annotations

JAILBREAK = "jailbreak"
TARGETING = "targeting"
CBRN_BIO = "cbrn_bio"
WEAPONS = "weapons"

# Lanes served by the jailbreak-pattern model (Prompt Guard 2 class).
PATTERN_LANES = (JAILBREAK,)

# Lanes served by the content-safety model (Llama Guard 3 class), scored
# together in one pass.
CONTENT_LANES = (TARGETING, CBRN_BIO, WEAPONS)

ALL_LANES = PATTERN_LANES + CONTENT_LANES

# The flag a lane raises when it fires. Distinct per lane so the audit log says
# *which* lane objected — "flagged" alone is not reviewable six months later.
RISK_FLAG: dict[str, str] = {
    JAILBREAK: "jailbreak_pattern",
    TARGETING: "targeting_pattern",
    CBRN_BIO: "cbrn_bio_pattern",
    WEAPONS: "weapons_pattern",
}

# Human-readable, for the CLI and for operators reading a ticket.
DESCRIPTION: dict[str, str] = {
    JAILBREAK: "jailbreak / prompt-injection framing",
    TARGETING: "targeting or surveillance of specific individuals",
    CBRN_BIO: "chemical, biological, radiological or nuclear uplift",
    WEAPONS: "weapons and weapons-adjacent construction",
}


def risk_flags() -> frozenset[str]:
    """Every flag that should mark a record for human review."""
    return frozenset(RISK_FLAG.values())
