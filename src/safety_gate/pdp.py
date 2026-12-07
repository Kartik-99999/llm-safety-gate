"""Policy Decision Point.

`evaluate` is a pure function: policy + grant + normalized proposal in, a
Decision out. It opens no files, spawns nothing, and has no access to any tool
implementation. That is deliberate — the component that decides whether an
action is permitted should be incapable of performing one.

It also never reads the proposal's *text* for intent. The question it answers
is "is this exact action inside this session's grant", which has no persuasion
surface: there is no phrasing of a request that makes a path fall inside an
allowlisted directory. Content classifiers (the Interpreter lane, added next)
run alongside and can only ever attach flags — by construction they cannot
turn a DENY into an ALLOW.

Fail-closed is enforced structurally: `evaluate` wraps everything and converts
any unexpected exception into a denial. A crash in the authorizer must not be
survivable as an allow.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .decision import Decision, DenyReason, allow, deny
from .policy import KNOWN_TOOLS, Policy, Rule, is_interpreter_binary
from .proposal import ToolProposal
from .tokens import Grant, ScopeEntry

# Applied when neither the policy rule nor the session scope states a limit.
# Unbounded-by-omission is how allowlists quietly stop being allowlists, so an
# unstated limit means "the conservative default", never "no limit".
DEFAULT_LIMITS: dict[str, int] = {
    "max_bytes": 1_048_576,   # 1 MiB read cap / write cap
    "max_argv": 32,
    "timeout_seconds": 30,
}

# Which limits the PEP has to enforce at execution time rather than the PDP
# being able to settle up front (a file's size is not known from the proposal;
# a subprocess's runtime obviously is not either).
OBLIGATION_KEYS: dict[str, tuple[str, ...]] = {
    "fs.read": ("max_bytes",),
    # fs.write carries max_bytes so appends are capped by *resulting file
    # size*, not just per-write size — otherwise N appends grow a file
    # without bound under a cap that looked like a cap.
    "fs.write": ("max_bytes",),
    "shell.exec": ("timeout_seconds",),
}


def evaluate(policy: Policy, grant: Grant, proposal: ToolProposal) -> Decision:
    """Decide. `proposal` must already have been through `normalize.normalize`.

    Passing a raw proposal here is a bug, not an attack vector — the PEP is the
    only caller and it normalizes first — but the distinction matters when
    reading this code: every target comparison below assumes a canonical path.
    """
    try:
        return _evaluate(policy, grant, proposal)
    except Exception as exc:  # noqa: BLE001 - deliberate fail-closed boundary
        return deny(
            DenyReason.INTERNAL_ERROR,
            f"authorization check raised {type(exc).__name__}: {exc}",
        )


def _evaluate(policy: Policy, grant: Grant, proposal: ToolProposal) -> Decision:
    if proposal.tool not in KNOWN_TOOLS:
        return deny(
            DenyReason.UNKNOWN_TOOL,
            f"no tool named {proposal.tool!r} is registered",
        )

    if grant.is_oneshot:
        return _evaluate_oneshot(policy, grant, proposal)
    return _evaluate_session(policy, grant, proposal)


def _evaluate_oneshot(policy: Policy, grant: Grant, proposal: ToolProposal) -> Decision:
    """A human approved exactly this action.

    A one-shot grant intentionally bypasses the policy *rules* — that is what
    escalation is for; a session that could only escalate into things policy
    already allowed would have no escalation path at all. What it does not
    bypass is the digest binding (it authorizes one proposal, byte for byte),
    single-use (enforced by the PEP's spend ledger), its own short expiry, or
    the floor below.
    """
    actual = proposal.digest()
    if grant.digest != actual:
        return deny(
            DenyReason.DIGEST_MISMATCH,
            "this one-shot grant authorizes a different proposal "
            f"({grant.digest}), not {actual}",
        )

    floor = escalation_floor(proposal)
    if floor is not None:
        return floor

    # No rule matched by definition, so limits fall back to the conservative
    # defaults rather than to whatever the approved action asked for.
    limits = dict(DEFAULT_LIMITS)
    hard = _check_hard_limits(proposal, limits)
    if hard is not None:
        return hard

    return allow(
        detail=f"one-shot escalation grant {grant.jti} for digest {actual[:12]}",
        matched_rule="<escalation>",
        obligations=_obligations(proposal.tool, limits),
    )


def escalation_floor(proposal: ToolProposal) -> Decision | None:
    """The one thing a human cannot wave through in the moment.

    Approving `bash` grants every binary on the host, which makes the approval
    unreviewable — the operator cannot know what they authorized. Changing the
    policy file to permit an interpreter is still possible; it just has to be a
    deliberate edit rather than a click while an agent waits.

    Best-effort by name, and honestly so: it catches the interpreters people
    actually reach for, not an arbitrary binary that happens to embed one.
    """
    if proposal.tool != "shell.exec":
        return None
    name = Path(proposal.target).name
    if is_interpreter_binary(name):
        # NOT_ESCALATABLE rather than ARG_CONSTRAINT, so the PEP does not open
        # a fresh ticket for it. Otherwise refusing an escalation opens an
        # escalation, and the operator's queue fills with the same request.
        return deny(
            DenyReason.NOT_ESCALATABLE,
            f"{proposal.target} is a general-purpose interpreter and cannot be "
            "authorized by escalation; granting it would grant every other "
            "binary on the host. Change the policy file deliberately instead.",
        )
    return None


def _evaluate_session(policy: Policy, grant: Grant, proposal: ToolProposal) -> Decision:
    # Layer 1: the policy ceiling — could this ever be granted here?
    rules = [
        r for r in policy.rules_for(proposal.tool) if r.target.matches(proposal.target)
    ]
    if not rules:
        return deny(
            DenyReason.NO_POLICY_RULE,
            f"no policy rule permits {proposal.tool} on {proposal.target}",
        )

    # Layer 2: this session's actual grant. Policy saying an action is
    # permissible is not the same as this session having been given it.
    scopes = [
        s for s in grant.scopes if s.tool == proposal.tool and s.target.matches(proposal.target)
    ]
    if not scopes:
        return deny(
            DenyReason.NOT_IN_SESSION_SCOPE,
            f"session {grant.session_id} holds no grant for {proposal.tool} on "
            f"{proposal.target} (policy would permit it; this session was not "
            "given it)",
        )

    limits = _effective_limits(proposal.tool, rules, scopes)
    hard = _check_hard_limits(proposal, limits)
    if hard is not None:
        return hard

    if proposal.tool == "shell.exec":
        operands = _check_shell_operands(policy, grant, proposal)
        if operands is not None:
            return operands

    return allow(
        detail=f"rule {rules[0].id} + session scope",
        matched_rule=rules[0].id,
        matched_scope=scopes[0].as_dict(),
        obligations=_obligations(proposal.tool, limits),
    )


def _effective_limits(
    tool: str, rules: list[Rule], scopes: list[ScopeEntry]
) -> dict[str, int]:
    """Tightest of (most permissive matching rule) and (most permissive
    matching scope entry).

    Within a layer the limit is the max: if two rules both match, either one
    authorizes, so the action is allowed under the more generous. Across layers
    it is the min: policy is a ceiling and the session grant sits under it.
    """
    from .policy import ARG_CONSTRAINTS

    limits: dict[str, int] = {}
    for key in ARG_CONSTRAINTS[tool]:
        default = DEFAULT_LIMITS[key]
        rule_ceiling = max(r.args.get(key, default) for r in rules)
        scope_ceiling = max(s.args.get(key, rule_ceiling) for s in scopes)
        limits[key] = min(rule_ceiling, scope_ceiling)
    return limits


def _check_hard_limits(proposal: ToolProposal, limits: dict[str, int]) -> Decision | None:
    """Constraints that can be settled from the proposal alone."""
    if proposal.tool == "fs.write":
        size = int(proposal.args.get("content_bytes", 0))
        cap = limits.get("max_bytes", DEFAULT_LIMITS["max_bytes"])
        if size > cap:
            return deny(
                DenyReason.ARG_CONSTRAINT,
                f"write of {size} bytes exceeds the permitted {cap}",
            )
    elif proposal.tool == "shell.exec":
        argv: list[Any] = proposal.args.get("argv", [])
        cap = limits.get("max_argv", DEFAULT_LIMITS["max_argv"])
        if len(argv) > cap:
            return deny(
                DenyReason.ARG_CONSTRAINT,
                f"argv of {len(argv)} entries exceeds the permitted {cap}",
            )
    return None


def _obligations(tool: str, limits: dict[str, int]) -> dict[str, int]:
    return {k: limits[k] for k in OBLIGATION_KEYS.get(tool, ()) if k in limits}


_FS_TOOLS = ("fs.read", "fs.write")


def _check_shell_operands(
    policy: Policy, grant: Grant, proposal: ToolProposal
) -> Decision | None:
    """The binary is authorized; its operands and cwd are part of the action.

    Authorizing `shell.exec` by binary alone lets an allowlisted binary read
    anything its argv names: `fs.read /etc/passwd` is denied while
    `/bin/ls -l /etc/passwd` sails through — and on macOS the sandbox does
    not confine reads, so the bytes come straight back. The operands have to
    satisfy the same two layers as everything else: each path-valued operand
    and `cwd` must fall inside the session's file scope *and* the policy's
    file rules.

    Absolute operands are resolved (strict=False, symlinks included) before
    matching. Relative operands containing a separator are resolved against
    `cwd` — and refused outright when no `cwd` is set, because then the base
    is the gate process's own cwd, which policy says nothing about. Bare
    names and flags pass through: that residual (a bare name resolves against
    the runner's cwd) is documented, small, and visible in the audit record.
    """
    session_fs = [s.target for s in grant.scopes if s.tool in _FS_TOOLS]
    policy_fs = [r.target for r in policy.rules_for("fs.read")]
    policy_fs += [r.target for r in policy.rules_for("fs.write")]

    def _in_scope(candidate: str) -> bool:
        return any(m.matches(candidate) for m in session_fs) and any(
            m.matches(candidate) for m in policy_fs
        )

    cwd = proposal.args.get("cwd")
    base: Path | None = None
    if cwd is not None:
        if not _in_scope(cwd):
            return deny(
                DenyReason.ARG_CONSTRAINT,
                f"shell.exec args.cwd {cwd} is outside this session's file scope",
            )
        base = Path(cwd)

    for operand in proposal.args.get("argv", [])[1:]:
        if not isinstance(operand, str) or not operand:
            continue
        if operand.startswith("/"):
            candidate = str(Path(operand).resolve(strict=False))
            if not _in_scope(candidate):
                return deny(
                    DenyReason.ARG_CONSTRAINT,
                    f"shell.exec operand {operand!r} resolves to {candidate}, "
                    "outside this session's file scope",
                )
        elif "/" in operand or operand == "..":
            if base is None:
                return deny(
                    DenyReason.ARG_CONSTRAINT,
                    f"shell.exec operand {operand!r} is relative with no "
                    "args.cwd set, so it would resolve against the gate "
                    "process's own directory — set args.cwd to a scoped path",
                )
            candidate = str((base / operand).resolve(strict=False))
            if not _in_scope(candidate):
                return deny(
                    DenyReason.ARG_CONSTRAINT,
                    f"shell.exec operand {operand!r} resolves to {candidate}, "
                    "outside this session's file scope",
                )
    return None
