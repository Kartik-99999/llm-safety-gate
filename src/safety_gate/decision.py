"""The result of an authorization check.

A Decision is what the PDP returns and what the PEP obeys. It is data, not
behaviour: the PDP has no execution access and the PEP has no policy opinion.
Keeping them separated by an inert value is what makes the boundary auditable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Effect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class DenyReason(str, Enum):
    """Machine-readable denial codes.

    These are stable strings because the audit log is meant to be aggregated
    later (P1 dashboard), and free-text reasons do not aggregate.
    """

    MALFORMED_PROPOSAL = "malformed_proposal"
    UNKNOWN_TOOL = "unknown_tool"
    NO_POLICY_RULE = "no_policy_rule"          # policy ceiling refused it
    NOT_IN_SESSION_SCOPE = "not_in_session_scope"  # session was never granted it
    ARG_CONSTRAINT = "arg_constraint"
    NOT_ESCALATABLE = "not_escalatable"        # no human approval can reach it
    AUDIT_WRITE_FAILED = "audit_write_failed"  # unrecordable, therefore not permitted
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"  # unconfinable, therefore not permitted
    INVALID_GRANT = "invalid_grant"
    GRANT_EXPIRED = "grant_expired"
    GRANT_SPENT = "grant_spent"
    GRANT_REVOKED = "grant_revoked"      # operator pulled this session/grant
    SESSION_BUDGET_EXHAUSTED = "session_budget_exhausted"  # out of actions/bytes; mint a new session
    DIGEST_MISMATCH = "digest_mismatch"
    NORMALIZATION_FAILED = "normalization_failed"
    INTERNAL_ERROR = "internal_error"          # fail-closed catch-all


# Flags that mean "a human should look at this". Everything else a lane can
# emit is operational — it describes the state of the monitoring, not the state
# of the request.
#
# The distinction exists because `loud` has to stay scarce to stay useful. If a
# classifier outage marked every action in the deployment for review, the mark
# would within a day mean nothing, and the flagged-but-allowed rung of the
# graduated response would be gone. Operational flags are still recorded on
# every record and are still greppable; they just do not raise the alarm.
def _risk_flags() -> frozenset[str]:
    # Imported lazily: decision.py is the lowest layer and must not depend on
    # the interpreter package at import time.
    from .interpreter.lanes import risk_flags

    return risk_flags() | {"rate_limit_exceeded"}


RISK_FLAGS = _risk_flags()


@dataclass(frozen=True)
class Decision:
    """Why an action may or may not proceed.

    obligations: limits the PEP must apply while executing — a read byte cap, a
    subprocess timeout. The PDP works these out because it is the component
    that read the policy; the PEP applies them because it is the component that
    touches the machine. Neither gets to hold both halves.

    flags: soft signals from the Interpreter (classifier lanes). Empty in v0's
    skeleton — the classifier is deliberately not wired yet. They exist on the
    type from the start because a flag must never be able to turn a DENY into
    an ALLOW; carrying them alongside the effect rather than folding them into
    it makes that structurally impossible.
    """

    effect: Effect
    reason: str
    detail: str = ""
    matched_rule: str | None = None
    matched_scope: dict[str, Any] | None = None
    # The command grammar that interpreted this shell action's argv (G05),
    # e.g. "ls". None for non-shell actions and for denials that never
    # reached grammar validation. The audit record needs it: "which
    # grammar authorized this" is otherwise unanswerable six months later.
    matched_schema: str | None = None
    obligations: dict[str, int] = field(default_factory=dict)
    flags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW

    @property
    def flagged(self) -> bool:
        return bool(self.flags)

    @property
    def risk_flagged(self) -> bool:
        """Worth a human's attention, as opposed to merely worth recording."""
        return any(flag in RISK_FLAGS for flag in self.flags)

    def as_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect.value,
            "reason": self.reason,
            "detail": self.detail,
            "matched_rule": self.matched_rule,
            "matched_scope": self.matched_scope,
            "matched_schema": self.matched_schema,
            "obligations": dict(self.obligations),
            "flags": list(self.flags),
        }


def deny(reason: DenyReason, detail: str = "", **kw: Any) -> Decision:
    return Decision(effect=Effect.DENY, reason=reason.value, detail=detail, **kw)


def allow(detail: str = "", **kw: Any) -> Decision:
    return Decision(effect=Effect.ALLOW, reason="authorized", detail=detail, **kw)
