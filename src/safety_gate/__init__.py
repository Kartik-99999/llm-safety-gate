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


Re-exports below are resolved lazily (PEP 562). Importing this package used to
pull in `pep` -> `tokens` -> `cryptography` and `PyJWT` eagerly, which meant the
*sandboxed child* paid for a full crypto stack on every single action despite
holding no key, no token and no policy. Nothing about which names are exported
changes; only when their modules get imported does.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

# name -> defining submodule. The child imports `tools` and `proposal` directly
# and touches none of these, so none of them load in the sandbox.
_EXPORTS = {
    "Decision": "decision",
    "DenyReason": "decision",
    "Effect": "decision",
    "EscalationStore": "escalation",
    "Ticket": "escalation",
    "evaluate": "pdp",
    "GateResponse": "pep",
    "PolicyEnforcementPoint": "pep",
    "Policy": "policy",
    "PolicyError": "policy",
    "load_policy": "policy",
    "ToolProposal": "proposal",
    "Grant": "tokens",
    "GrantError": "tokens",
    "ScopeEntry": "tokens",
    "SpendLedger": "tokens",
    "verify_token": "tokens",
}

if TYPE_CHECKING:  # keeps type checkers and IDEs seeing the real symbols
    from .decision import Decision, DenyReason, Effect
    from .escalation import EscalationStore, Ticket
    from .pdp import evaluate
    from .pep import GateResponse, PolicyEnforcementPoint
    from .policy import Policy, PolicyError, load_policy
    from .proposal import ToolProposal
    from .tokens import (
        Grant,
        GrantError,
        ScopeEntry,
        SpendLedger,
        verify_token,
    )


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = value  # resolve once, then it is a plain global
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_EXPORTS))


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
