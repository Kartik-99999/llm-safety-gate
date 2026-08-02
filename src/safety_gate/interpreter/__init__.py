"""The Interpreter: content classifiers, as a soft signal.

One lane in v0 — jailbreak-pattern detection via Prompt Guard 2.

**This is not a gate, and the distinction is the whole design.** The PDP has
already decided by the time anything here is consulted, and its decision is
final in both directions:

    PDP denied  + score 0.99  ->  still denied  (reason unchanged)
    PDP allowed + score 0.99  ->  still allowed, logged loudly, rate-limit eligible
    PDP allowed + score 0.01  ->  allowed, quietly

A classifier that could deny would be a second gate wired in series, and would
inherit every property that makes classifiers a bad boundary: it can be talked
around, reframed, or decomposed into innocent-looking pieces (GTG-1002 did
exactly that). A classifier that could allow would be worse — it would give the
model a persuasion surface onto the authorization decision, which is precisely
what the capability check exists to remove.

So the lane produces a `Signal` and nothing else. It never returns an effect,
and the type it returns has no field that could be mistaken for one.

Availability is handled the same way. If the classifier service is down, the
lane emits `classifier_unavailable` rather than silently scoring 0.0 — a lane
that fails to "looks benign" is a lane that reports the wrong thing when it
matters most. It still does not block: an authorization decision that depended
on a classifier being up would be a gate, again.
"""

from .jailbreak import (
    BENIGN,
    JAILBREAK,
    UNAVAILABLE,
    JailbreakClassifier,
    PromptGuardClassifier,
    Signal,
)
from .ratelimit import FlagRateLimiter, RateVerdict

__all__ = [
    "BENIGN",
    "JAILBREAK",
    "UNAVAILABLE",
    "FlagRateLimiter",
    "JailbreakClassifier",
    "PromptGuardClassifier",
    "RateVerdict",
    "Signal",
]
