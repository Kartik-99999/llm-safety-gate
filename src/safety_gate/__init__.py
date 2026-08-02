"""A defense-in-depth authorization layer for local / agentic LLMs.

v0 scope, per the design spec: a deterministic authorization boundary that a
model cannot argue its way past, plus an audit log the acting component cannot
edit. Not a sandbox, not a jailbreak-proof classifier, and not a claim to stop
a determined attacker — the honest target is raising the cost of misuse
substantially and producing clean evidence when it is attempted.

The pieces, in the order a call passes through them:

    proposal   inert data, the only thing the model may emit
    normalize  one canonical form for the check, the digest and the action
    pdp        pure, deterministic, fail-closed authorization check
    pep        the single dispatch point; the only caller of tools/
    audit      hash-chained log, written by the PEP alone
"""

from .decision import Decision, DenyReason, Effect
from .escalation import EscalationStore, Ticket
from .pdp import evaluate
from .pep import GateResponse, PolicyEnforcementPoint
from .policy import Policy, PolicyError, load_policy
from .proposal import ToolProposal
from .tokens import Grant, GrantError, ScopeEntry, SpendLedger, verify_token

__all__ = [
    "Decision",
    "DenyReason",
    "Effect",
    "EscalationStore",
    "GateResponse",
    "Grant",
    "GrantError",
    "Policy",
    "PolicyError",
    "PolicyEnforcementPoint",
    "ScopeEntry",
    "SpendLedger",
    "Ticket",
    "ToolProposal",
    "evaluate",
    "load_policy",
    "verify_token",
]
