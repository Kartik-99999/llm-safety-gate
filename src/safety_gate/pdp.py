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
from .schemas import SCHEMAS, get_schema
from .schemas import validate as validate_shape
from .tokens import Grant, ScopeEntry

# Applied when neither the policy rule nor the session scope states a limit.
# Unbounded-by-omission is how allowlists quietly stop being allowlists, so an
# unstated limit means "the conservative default", never "no limit".
DEFAULT_LIMITS: dict[str, int] = {
    "max_bytes": 1_048_576,   # 1 MiB read cap / write cap
    "max_argv": 32,
    "timeout_seconds": 30,
}

# Hard ceiling on any effective max_bytes, however generous the policy. A
# single read lands wholly in memory (child buffer + JSON + parent copy),
# so the policy value is a memory budget whether the operator meant it or
# not — 16 MiB bounds the transient to survivable. Reads past it truncate
# (their size is unknowable up front, so they cannot deny); writes past
# it are already refused earlier by the 1 MiB proposal bound.
EFFECTIVE_MAX_BYTES = 16 * 1024 * 1024


def _clamp(key: str, value: int) -> int:
    if key == "max_bytes":
        return min(value, EFFECTIVE_MAX_BYTES)
    return value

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

    schema_name: str | None = None
    if proposal.tool == "shell.exec":
        # Shape without scope: escalation exists to reach beyond policy
        # roots, so paths are not re-matched here — but the argv must
        # still be interpretable. An approval for flags the gate cannot
        # parse is unreviewable no matter who signed it (same principle
        # as the interpreter floor). NOT_ESCALATABLE, so refusing it
        # does not open a fresh ticket for the same request.
        schema_name = Path(proposal.target).name
        shape_deny = check_shape_only(proposal)
        if shape_deny is not None:
            return shape_deny

    return allow(
        detail=f"one-shot escalation grant {grant.jti} for digest {actual[:12]}",
        matched_rule="<escalation>",
        matched_schema=schema_name,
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

    # Layer 3: limits — per rule, not pooled. An action is allowed iff
    # some SINGLE rule fully covers it (with the session scopes); the
    # winner is attributed and its limits enforced. Pooling maxima across
    # rules and attributing rules[0] would let a loose rule's limits ride
    # a tight rule's name — authorization by one rule, runtime budget
    # from another. (For threshold limits the allow-set equals the old
    # max-union — the proof is in the overlap tests — but attribution
    # and obligations are now truthful.)
    winner: Rule | None = None
    for rule in rules:
        candidate = _rule_limits(proposal.tool, rule, scopes)
        if _check_hard_limits(proposal, candidate) is None:
            winner = rule
            break
    if winner is None:
        # Report against the pooled limits, as before, so the denial
        # message keeps its shape ("write of X bytes exceeds Y").
        pooled = _effective_limits(proposal.tool, rules, scopes)
        hard = _check_hard_limits(proposal, pooled)
        if hard is not None:
            return hard
        return deny(
            DenyReason.INTERNAL_ERROR,
            "no single rule covers this action's limits",
        )
    covering = _covering_scope(proposal, winner, scopes)

    schema_name: str | None = None
    if proposal.tool == "shell.exec":
        semantics = _check_shell_semantics(policy, grant, proposal)
        if semantics is not None:
            return semantics
        schema_name = Path(proposal.target).name

    return allow(
        detail=f"rule {winner.id} + session scope",
        matched_rule=winner.id,
        matched_scope=covering.as_dict(),
        matched_schema=schema_name,
        obligations=_obligations(
            proposal.tool, _pair_limits(proposal.tool, winner, covering)),
    )


def _effective_limits(
    tool: str, rules: list[Rule], scopes: list[ScopeEntry]
) -> dict[str, int]:
    """Pooled limits across all matching rules and scopes.

    Kept for denial messages only ("write of X bytes exceeds Y" reads the
    same as before). Decisions and obligations use the winning pair (see
    `_rule_limits` / `_pair_limits`): pooled maxima are fine for telling
    the operator how far off they were, but the action must run under the
    limits of the rule and scope entry that actually authorized it.
    """
    from .policy import ARG_CONSTRAINTS

    limits: dict[str, int] = {}
    for key in ARG_CONSTRAINTS[tool]:
        default = DEFAULT_LIMITS[key]
        rule_ceiling = max(r.args.get(key, default) for r in rules)
        scope_ceiling = max(s.args.get(key, rule_ceiling) for s in scopes)
        limits[key] = _clamp(key, min(rule_ceiling, scope_ceiling))
    return limits


def _rule_limits(
    tool: str, rule: Rule, scopes: list[ScopeEntry]
) -> dict[str, int]:
    """This rule's limits against the loosest matching scope entry.

    Answers "could this rule authorize, with the best scope available".
    A scope entry silent on a key inherits the rule's value (it does not
    narrow what it does not mention); across the two layers the min wins.
    """
    from .policy import ARG_CONSTRAINTS

    limits: dict[str, int] = {}
    for key in ARG_CONSTRAINTS[tool]:
        default = DEFAULT_LIMITS[key]
        rule_value = rule.args.get(key, default)
        scope_best = max(s.args.get(key, rule_value) for s in scopes)
        limits[key] = _clamp(key, min(rule_value, scope_best))
    return limits


def _pair_limits(
    tool: str, rule: Rule, scope: ScopeEntry
) -> dict[str, int]:
    """The limits of the authorizing (rule, scope entry) pair.

    Obligations run under these: tightest honest budget — the action was
    authorized by this pair, so it executes under this pair, not under a
    pooled maximum no single authorizer stood behind.
    """
    from .policy import ARG_CONSTRAINTS

    limits: dict[str, int] = {}
    for key in ARG_CONSTRAINTS[tool]:
        default = DEFAULT_LIMITS[key]
        rule_value = rule.args.get(key, default)
        limits[key] = _clamp(key, min(rule_value, scope.args.get(key, rule_value)))
    return limits


def _covering_scope(
    proposal: ToolProposal, rule: Rule, scopes: list[ScopeEntry]
) -> ScopeEntry:
    """First scope entry that jointly covers the proposal with `rule`.

    The winner loop guarantees one exists (it covered under the loosest
    scope, so some entry covers); the first is attributed. Falls back to
    scopes[0] only if the guarantee ever breaks — fail-attributed, never
    fail-open, since the decision was already made.
    """
    for scope in scopes:
        if _check_hard_limits(proposal, _pair_limits(proposal.tool, rule, scope)) is None:
            return scope
    return scopes[0]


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


def check_shape_only(proposal: ToolProposal):
    """Grammar without scope: is this argv interpretable at all?

    Shared by the one-shot path (escalation reaches beyond policy roots,
    so paths are not re-matched — but uninterpretable flags stay denied)
    and the CLI's approve pre-check (refuse to mint for the uninterpretable
    rather than minting a grant that dies unspent). Returns a denial or None.
    Unknown commands and malformed argv are NOT_ESCALATABLE: no approval
    can make the gate understand them, so no ticket is opened.
    """
    command = Path(proposal.target).name
    schema = get_schema(command)
    if schema is None:
        return deny(
            DenyReason.NOT_ESCALATABLE,
            f"no command schema for {command!r}: the gate cannot interpret "
            f"its arguments, so it refuses rather than guessing (known "
            f"commands: {sorted(SCHEMAS)}; adding one is a reviewed code "
            "change with adversarial tests, not a policy edit)",
        )
    argv = proposal.args.get("argv", [])
    shape = validate_shape(schema, list(argv[1:]), proposal.args.get("cwd"))
    if not shape.ok:
        return deny(DenyReason.NOT_ESCALATABLE, shape.error)
    return None


def _check_shell_semantics(
    policy: Policy, grant: Grant, proposal: ToolProposal
) -> Decision | None:
    """The binary is authorized; its operands and cwd are part of the action.

    Authorizing `shell.exec` by binary alone lets an allowlisted binary read
    anything its argv names. The grammar (`schemas`) interprets every token
    first — unknown commands and uninterpretable argv are denied before any
    path is even looked at — and then each path the grammar found is matched
    against the same two layers as everything else, typed by kind: paths the
    command READS need fs.read session scope plus an fs.read policy rule,
    paths it WRITES need the fs.write side. A write smuggled through a
    read-only session fails here even when the names line up.

    Scope failures are ARG_CONSTRAINT (a human can approve the paths —
    that is what escalation is for); shape failures are NOT_ESCALATABLE
    (no approval can make flags interpretable).
    """
    shape_deny = check_shape_only(proposal)
    if shape_deny is not None:
        return shape_deny

    schema = get_schema(Path(proposal.target).name)
    # Internal invariant: check_shape_only just proved it exists.
    assert schema is not None  # noqa: S101
    shape = validate_shape(
        schema, list(proposal.args.get("argv", [])[1:]),
        proposal.args.get("cwd"))
    # Invariant: validated above; this re-reads the paths.
    assert shape.ok  # noqa: S101

    session_read = [s.target for s in grant.scopes if s.tool == "fs.read"]
    session_write = [s.target for s in grant.scopes if s.tool == "fs.write"]
    policy_read = [r.target for r in policy.rules_for("fs.read")]
    policy_write = [r.target for r in policy.rules_for("fs.write")]

    def _in_scope(candidate: str, session: list, rules: list) -> bool:
        return any(m.matches(candidate) for m in session) and any(
            m.matches(candidate) for m in rules
        )

    cwd = proposal.args.get("cwd")
    base: Path | None = None
    if cwd is not None:
        # The sandbox binds the cwd, so it must be scoped even when the
        # action's own operands never touch it. Union of kinds: the cwd is
        # a base, not itself a read or a write.
        if not _in_scope(cwd, session_read + session_write,
                         policy_read + policy_write):
            return deny(
                DenyReason.ARG_CONSTRAINT,
                f"shell.exec args.cwd {cwd} is outside this session's file scope",
            )
        base = Path(cwd)

    for operand in shape.read_paths:
        candidate = _resolve_operand(operand, base)
        if not _in_scope(candidate, session_read, policy_read):
            return deny(
                DenyReason.ARG_CONSTRAINT,
                f"shell.exec operand {operand!r} resolves to {candidate}, "
                "outside this session's file scope",
            )
    for operand in shape.write_paths:
        candidate = _resolve_operand(operand, base)
        if not _in_scope(candidate, session_write, policy_write):
            return deny(
                DenyReason.ARG_CONSTRAINT,
                f"shell.exec operand {operand!r} resolves to {candidate}, "
                "outside this session's write scope",
            )
    return None


def _resolve_operand(operand: str, base: Path | None) -> str:
    """Resolve one grammar-found path the way the binary will see it.

    Absolute paths resolve directly; relative ones (bare names included)
    resolve against the pinned cwd. `base` is None only when there are no
    relative paths — the grammar enforces that — so the assert documents
    an invariant rather than handling input.
    """
    if operand.startswith("/"):
        return str(Path(operand).resolve(strict=False))
    # Invariant: callers pin cwd before relative operands.
    assert base is not None, "relative operand without a pinned cwd"  # noqa: S101
    return str((base / operand).resolve(strict=False))
