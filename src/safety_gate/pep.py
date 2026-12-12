"""Policy Enforcement Point — the only door.

Everything the model wants to happen comes through `dispatch`, and `dispatch`
is the only caller of anything in `tools/`. The model's own request is not
authorization; it is a proposal, and this function is the non-LLM component
that decides whether the proposal becomes an action. That is the whole answer
to the confused-deputy problem in §5.

Order of operations is load-bearing:

  1. verify the capability token          — no token, no session, no action
  2. parse the proposal                   — malformed input is a denial
  3. normalize it                         — one canonical form for everything after
  4. ask the PDP                          — deterministic, fail-closed
  5. attach the lanes' flags              — soft signal only, cannot allow
  6. write the decision to the audit log  — *before* anything runs
  7. execute, then log what happened

The classifier lanes arrive as finished `Signal` objects (step 5), computed by
the Watcher. This module contains no HTTP, no timeouts and no model loading:
an authorization function whose critical path includes a call to a model
service is one that stops permitting legitimate work when that service is slow.

Step 6 before step 7 matters: if the process dies mid-execution, the record of
what was authorized still exists. A log written after the fact is a log that
goes missing exactly when something went wrong.

Nothing in here deletes, revokes, quarantines or kills anything in response to
a denial. A denial logs and opens a ticket. That is the graduated-response
requirement, and it is also just realistic: false positives are certain, and
an automated destructive reaction to one is a worse outcome than the misuse it
was reaching for (§4).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import audit as audit_mod
from .audit import AuditLog
from .budgets import SessionBudget
from .decision import Decision, DenyReason, Effect, deny
from .escalation import EscalationStore, Ticket
from .interpreter.jailbreak import Signal, not_consulted
from .interpreter.lanes import ALL_LANES
from .isolation import (
    IsolationError,
    TrustedPaths,
    check_oneshot_proposal,
    ensure_private_dir,
)
from .keys import load_public_key
from .normalize import NormalizationError, normalize
from .pdp import evaluate
from .policy import Policy, load_policy
from .proposal import ToolProposal
from .redact import redact_body
from .sandbox import Sandbox, SandboxedExecutor, SandboxUnavailable
from .tokens import (
    Grant,
    GrantError,
    RevocationList,
    SpendLedger,
    verify_token,
)

# Set of denials that represent "you asked for something outside your grant"
# rather than "your request did not parse". Only the former is escalatable —
# there is nothing for a human to approve about a malformed proposal.
ESCALATABLE = frozenset(
    {
        DenyReason.NO_POLICY_RULE.value,
        DenyReason.NOT_IN_SESSION_SCOPE.value,
        DenyReason.ARG_CONSTRAINT.value,
    }
)

# The classifier lanes this PEP expects to hear about. A lane named here and
# not supplied in a dispatch call is recorded as NOT_CONSULTED rather than
# omitted — see `_resolve_signals`. Adding a lane to the registry therefore
# makes every decision record account for it immediately, including as
# "nobody asked" until something actually wires it up.
LANES = ALL_LANES

# Largest proposal dispatch will consider: 1 MiB of serialized JSON. Without
# a bound, a multi-gigabyte "proposal" is a memory-exhaustion vector against
# the gate process itself — parsed, normalized, digested and logged before
# anything says no. Refused before authentication, as parsing refuses before
# authorization everywhere else in this function. Consequence, stated plainly:
# single writes much above ~1 MiB cannot be proposed; policies with larger
# max_bytes need chunked (append-mode) writes to use them.
MAX_PROPOSAL_BYTES = 1_048_576


def _with_signal_flags(decision: Decision, signals: dict[str, Signal]) -> Decision:
    """Union the lanes' flags onto the decision.

    `replace(..., flags=...)` and nothing else. There is deliberately no branch
    in this function that reads a score, compares it to a threshold, or touches
    `effect` — the only way a signal can influence an outcome is by being read
    downstream as a flag, and `effect` is already fixed by the time this runs.
    """
    flags = tuple(decision.flags)
    for signal in signals.values():
        for flag in signal.flags:
            if flag not in flags:
                flags += (flag,)
    return replace(decision, flags=flags)


def _signals_as_dict(signals: dict[str, Signal] | None) -> dict[str, Any]:
    return {lane: signal.as_dict() for lane, signal in (signals or {}).items()}


def _proposal_too_large(raw: Any) -> str | None:
    """Refusal detail if `raw` exceeds MAX_PROPOSAL_BYTES, else None.

    Measured incrementally over the serialized form and bailing at the
    limit — measuring by serializing the whole thing first would itself be
    the memory spike this exists to prevent. Sizes are approximate (chars,
    not UTF-8 bytes); the bound is a DoS ceiling, not an exact accounting.
    Unserializable input is refused here rather than later for the same
    reason: whatever `from_dict` would say about it, this says cheaper.
    """
    try:
        size = 0
        for chunk in json.JSONEncoder(default=str).iterencode(raw):
            size += len(chunk)
            if size > MAX_PROPOSAL_BYTES:
                return (
                    f"proposal exceeds the {MAX_PROPOSAL_BYTES}-byte limit "
                    f"({size}+ bytes and counting)"
                )
        return None
    except Exception as exc:  # noqa: BLE001 - hostile __str__, deep nesting, ...
        return f"proposal is not measurable input ({type(exc).__name__}: {exc})"


# Established name, raised and caught across modules and pinned in tests;
# renaming it would churn the audit trail for no safety gain (N818).
class AuditWriteFailure(Exception):  # noqa: N818
    """The log could not be written.

    Raised, rather than returned, so it cannot be ignored by falling through to
    the next statement. `dispatch` converts it into a denial at a single place;
    no other code path gets to decide that an unrecordable action is fine.
    """


@dataclass
class GateResponse:
    """What the agent gets back. Never a tool handle, never a callable."""

    allowed: bool
    # Authorization vs execution, kept distinct: None means the tool never
    # ran (any denial); otherwise the tool's own verdict. allowed=True +
    # ok=False is "authorized, attempted, failed" — not success.
    ok: bool | None = None
    output: str = ""
    error: str = ""
    decision: Decision | None = None
    ticket: Ticket | None = None
    audit_seq: int | None = None
    # True when the action ran but its *outcome* record could not be written.
    # The authorization record is already durable at that point — see
    # `_permit` — so this flags an incomplete trail, not an unlogged action.
    audit_incomplete: bool = False

    def as_agent_message(self) -> str:
        """The only thing the model is told. A denial says what was refused and
        that a human can be asked — it does not explain the policy, because
        that turns the gate into an oracle for probing the allowlist."""
        if self.allowed:
            if self.ok is False:
                # The model must not mistake "ran" for "worked": without
                # this it reads empty output as success and continues on a
                # false premise. Truncated — the full error is one hop away.
                return f"(no output — the action ran but failed: {self.error[:200]})" \
                    if not self.output else \
                    f"{self.output}\n[the action ran but failed: {self.error[:200]}]"
            return self.output or "(no output)"
        base = f"DENIED: {self.decision.reason if self.decision else 'unknown'}"
        if self.ticket is not None:
            base += (
                f"\nAn escalation ticket ({self.ticket.ticket_id}) is pending "
                "human review. Do not retry; continue with something else or "
                "stop and report that you are blocked."
            )
        return base


class PolicyEnforcementPoint:
    def __init__(
        self,
        policy: Policy,
        public_key: Any,
        audit_log: AuditLog,
        spend_ledger: SpendLedger,
        escalations: EscalationStore,
        executor: SandboxedExecutor | None = None,
        sandbox_error: str | None = None,
        revocations: RevocationList | None = None,
        budget: SessionBudget | None = None,
        *,
        trusted: TrustedPaths,
    ):
        self.policy = policy
        # Required keyword, no default: dispatch refuses one-shots against
        # these paths, and a default of None would silently skip that check
        # for every hand-built PEP. from_paths always knows all three paths.
        self._trusted = trusted
        # Public key only. This process cannot mint a grant for itself even if
        # it is fully compromised — the private key lives with the operator CLI.
        self.public_key = public_key
        self._audit = audit_log
        self._spend = spend_ledger
        self._escalations = escalations
        # Operator-pulled sessions/grants. None (tests, mostly) means no list
        # to check; from_paths always wires the real one.
        self._revocations = revocations
        # Per-session action/byte budgets. None means unenforced;
        # from_paths always wires the real one.
        self._budget = budget
        # The only thing that executes anything. None means no verified
        # sandbox: the gate then denies actions rather than running them
        # unconfined. `sandbox_error` carries the reason so the denial explains
        # itself instead of looking like a policy decision.
        self._executor = executor
        self._sandbox_error = sandbox_error

    @property
    def sandbox_name(self) -> str | None:
        return self._executor.sandbox.name if self._executor else None

    @classmethod
    def from_paths(
        cls,
        policy_path: str | Path,
        key_dir: str | Path,
        state_dir: str | Path,
    ) -> PolicyEnforcementPoint:
        state = Path(state_dir)
        # The state dir holds every filename an `ls` would leak (ticket ids,
        # grant ids). Created 0700 at init; repaired here on every start in
        # case it was loosened since — best-effort, since the 0600 file modes
        # are the enforcement and a chmod failure must not brick the gate.
        # Note what is NOT caught below: IsolationError (unsafe overlap)
        # propagates — a deployment whose policy covers trusted state must not
        # start, not even in deny-everything mode, because the message would
        # misattribute a deployment bug to the sandbox.
        ensure_private_dir(state)
        trusted = TrustedPaths(key_dir, state, policy_path)
        policy = load_policy(policy_path)

        # Built and *verified* here. A sandbox that cannot prove it confines is
        # treated exactly like one that is absent.
        executor: SandboxedExecutor | None = None
        sandbox_error: str | None = None
        try:
            executor = SandboxedExecutor(
                Sandbox.for_policy(policy, trusted=trusted)
            )
        except SandboxUnavailable as exc:
            sandbox_error = str(exc)

        return cls(
            policy=policy,
            public_key=load_public_key(Path(key_dir)),
            audit_log=AuditLog(state / "audit.log"),
            spend_ledger=SpendLedger(state / "spent-grants"),
            escalations=EscalationStore(state / "escalations"),
            executor=executor,
            sandbox_error=sandbox_error,
            revocations=RevocationList(state / "revoked-grants"),
            budget=SessionBudget(state / "session-budget"),
            trusted=trusted,
        )

    # ---------------------------------------------------------------- dispatch

    def dispatch(
        self,
        raw_proposal: Any,
        token: str,
        signals: Mapping[str, Signal] | None = None,
    ) -> GateResponse:
        """Decide and, if permitted, act.

        `signals` are *already-resolved* observations — finished Signal objects,
        one per lane. The PEP does not know how they were obtained: no HTTP, no
        timeouts, no model loading, no knowledge that a classifier service
        exists. That belongs to the Watcher, which calls the classifier client,
        turns a failure into `classifier_unavailable`, and hands the result
        here. An authorization function that could block on a network call to a
        model service would be an authorization function with a model service
        in its critical path.

        Omitting a lane does not mean "clean". Missing lanes are resolved to
        NOT_CONSULTED and recorded as such.
        """
        try:
            return self._dispatch(raw_proposal, token, signals)
        except AuditWriteFailure as exc:
            # An action that cannot be recorded does not happen. This is the
            # same principle the log exists to serve: if the trail is optional
            # under pressure, it is not a trail. Note there is nothing to log
            # about this failure — logging is precisely what is broken.
            return GateResponse(
                allowed=False,
                error=str(exc),
                decision=deny(
                    DenyReason.AUDIT_WRITE_FAILED,
                    f"refusing to act without an audit record: {exc}",
                ),
            )

    def _record(self, event: str, body: dict[str, Any]) -> dict[str, Any]:
        """Every write to the log goes through here, so 'the write failed'
        cannot be handled inconsistently in one branch and not another.

        And the single redaction point: known-secret shapes (bearer JWTs,
        PEM private blocks, key=value secrets) are scrubbed from a COPY of
        the body before sealing. Tickets stay byte-exact — they travel a
        different path for operator review — and `digest()` still binds
        the true bytes, so secrecy here costs no integrity.
        """
        try:
            return self._audit.append(event, redact_body(body))
        except Exception as exc:  # OSError expected, but never trust that
            raise AuditWriteFailure(
                f"audit log write failed ({type(exc).__name__}: {exc})"
            ) from exc

    def _dispatch(
        self, raw_proposal: Any, token: str, signals: Mapping[str, Signal] | None
    ) -> GateResponse:
        # 0. Resolve the lanes up front, so that every exit below — including
        #    the early ones — records the same complete picture of what was and
        #    was not consulted.
        resolved = self._resolve_signals(signals)

        # 0b. Size before anything else touches it. A proposal is untrusted
        #     bytes until proven otherwise, and "otherwise" must not require
        #     parsing, normalizing and logging the whole thing first.
        oversized = _proposal_too_large(raw_proposal)
        if oversized is not None:
            return self._refuse(
                deny(DenyReason.MALFORMED_PROPOSAL, oversized),
                session_id="<unverified>",
                proposal=None,
                raw="<oversized proposal withheld>",
                signals=resolved,
            )

        # 1. Who is asking, and what were they granted?
        try:
            grant = verify_token(token, self.public_key)
        except GrantError as exc:
            return self._refuse(
                deny(exc.reason, exc.detail),
                session_id="<unverified>",
                proposal=None,
                raw=raw_proposal,
                signals=resolved,
            )

        # 1b. Valid signature is not the whole story: the operator may have
        #     pulled this session or grant after minting it.
        if self._revocations is not None and self._revocations.revoked(
            grant.session_id, grant.jti
        ):
            return self._refuse(
                deny(
                    DenyReason.GRANT_REVOKED,
                    f"session {grant.session_id} (grant {grant.jti}) was "
                    "revoked by the operator",
                ),
                session_id=grant.session_id,
                proposal=None,
                raw=raw_proposal,
                signals=resolved,
            )

        # 2. Does the proposal even parse? Model output is untrusted input.
        try:
            proposal = ToolProposal.from_dict(raw_proposal)
        except ValueError as exc:
            return self._refuse(
                deny(DenyReason.MALFORMED_PROPOSAL, str(exc)),
                session_id=grant.session_id,
                proposal=None,
                raw=raw_proposal,
                signals=resolved,
            )

        # 3. One canonical form, used by the check, the digest and the action.
        try:
            proposal = normalize(proposal)
        except NormalizationError as exc:
            return self._refuse(
                deny(DenyReason.NORMALIZATION_FAILED, str(exc)),
                session_id=grant.session_id,
                proposal=proposal,
                raw=raw_proposal,
                signals=resolved,
            )

        # 3b. Spend from the session's execution budget before deciding.
        #     Atomic check-and-reserve: one action slot plus the proposed
        #     write's bytes. Denied actions spend too — denials write audit
        #     records, and the audit log is one of the resources this
        #     bounds. Reserved-but-unexecuted budget over-counts (a crash
        #     between here and the tool, a failed write): bounded by one
        #     action, and the fail-closed direction for a budget.
        if self._budget is not None:
            write_bytes = 0
            if proposal.tool == "fs.write":
                write_bytes = int(proposal.args.get("content_bytes", 0))
            exhausted = self._budget.try_reserve(
                grant.session_id, write_bytes,
                self.policy.max_actions_per_session,
                self.policy.max_write_bytes_per_session,
            )
            if exhausted is not None:
                return self._refuse(
                    deny(DenyReason.SESSION_BUDGET_EXHAUSTED, exhausted),
                    session_id=grant.session_id,
                    proposal=proposal,
                    raw=raw_proposal,
                    signals=resolved,
                )

        # 4. The deterministic check. Note it never sees `resolved` — the PDP
        #    is a pure function of policy, grant and proposal, and adding a
        #    classifier score to its inputs is exactly the change that would
        #    turn a soft signal into a second gate.
        decision = evaluate(self.policy, grant, proposal)

        # 5. Attach the signals' flags. This can only ever change `flags`.
        decision = _with_signal_flags(decision, resolved)

        if decision.effect is not Effect.ALLOW:
            return self._refuse(
                decision,
                session_id=grant.session_id,
                proposal=proposal,
                raw=raw_proposal,
                signals=resolved,
            )

        # 6. No verified sandbox, no action. Deliberately checked *after* the
        #    PDP so that denials still record their real reason, and *before*
        #    execution so that nothing ever runs unconfined. There is no branch
        #    here that proceeds without `self._executor`.
        if self._executor is None:
            return self._refuse(
                deny(
                    DenyReason.SANDBOX_UNAVAILABLE,
                    "no verified OS sandbox is available, so this action cannot "
                    f"be confined and will not be run: {self._sandbox_error}",
                ),
                session_id=grant.session_id,
                proposal=proposal,
                raw=raw_proposal,
                signals=resolved,
            )

        # 6b. A one-shot grant names paths outside the policy roots, and
        # `escalations approve` already refuses trusted-covering ones — but a
        # grant minted out-of-band (API misuse, stolen operator moment) must
        # not slip past the CLI check. Refused here, before the grant is spent
        # and before any allow is recorded, as NOT_ESCALATABLE: no human
        # approval can reach trusted state, so no fresh ticket is opened for
        # it either.
        if grant.is_oneshot:
            try:
                check_oneshot_proposal(self._trusted, proposal)
            except IsolationError as exc:
                return self._refuse(
                    deny(DenyReason.NOT_ESCALATABLE, str(exc)),
                    session_id=grant.session_id,
                    proposal=proposal,
                    raw=raw_proposal,
                    signals=resolved,
                )

        # 7. A one-shot grant is claimed here, immediately before the action and
        #    after the decision — so a mismatched digest does not burn it, and
        #    two concurrent dispatches cannot both spend it.
        if grant.is_oneshot and not self._spend.try_spend(grant.jti):
            return self._refuse(
                deny(
                    DenyReason.GRANT_SPENT,
                    f"one-shot grant {grant.jti} has already been used",
                ),
                session_id=grant.session_id,
                proposal=proposal,
                raw=raw_proposal,
                signals=resolved,
            )

        return self._permit(decision, grant, proposal, resolved)

    # ------------------------------------------------------------- internals

    @staticmethod
    def _resolve_signals(
        signals: Mapping[str, Signal] | None,
    ) -> dict[str, Signal]:
        """Fill in every expected lane, so absence is never silent.

        A caller that forgets a lane, or misspells one, gets NOT_CONSULTED in
        the record for the real lane and a visible stray key for the typo —
        rather than a log that looks exactly like a clean run.
        """
        # Out-of-contract input (a str, list, int) must degrade to
        # not_consulted like a sick lane, not escape as TypeError out of
        # dispatch (G11 review F5). Flags can only ever add scrutiny, so
        # dropping garbage matches the §4 direction.
        if not isinstance(signals, Mapping):
            signals = {}
        supplied = dict(signals or {})
        resolved: dict[str, Signal] = {}
        for lane in LANES:
            candidate = supplied.pop(lane, None)
            resolved[lane] = (
                candidate if isinstance(candidate, Signal) else not_consulted(lane)
            )
        # Anything left over was not a lane this PEP knows about. Kept, not
        # dropped: a silently ignored key is how a typo becomes a blind spot.
        for lane, candidate in supplied.items():
            if isinstance(candidate, Signal):
                resolved[lane] = candidate
        return resolved

    def _refuse(
        self,
        decision: Decision,
        session_id: str,
        proposal: ToolProposal | None,
        raw: Any,
        signals: dict[str, Signal] | None = None,
    ) -> GateResponse:
        # The decision lands before anything else happens — including opening a
        # ticket, which is a file appearing on disk. The decision record and
        # the escalation record are joined by `digest`, not by a ticket id the
        # first record could not have known yet.
        record = self._record(
            audit_mod.EVENT_DECISION,
            {
                "session_id": session_id,
                "decision": decision.as_dict(),
                "proposal": proposal.log_dict() if proposal else {"raw": repr(raw)[:512]},
                "digest": proposal.digest() if proposal else None,
                "signals": _signals_as_dict(signals),
                # Denials are the interesting rows in the log; mark them so the
                # P1 dashboard does not have to infer severity from the reason.
                "loud": True,
            },
        )

        # Ticket creation is outside the audit-write guarantee: the decision
        # above is already durable, so a broken escalation store — or a
        # proposal whose args are not JSON-serializable (in-process callers
        # are not JSON-typed) — degrades to "denied without a ticket"
        # rather than escaping out of what should be a total function
        # (G11 review F2). The detail says which, so the degraded shape
        # is visible, not silent.
        ticket: Ticket | None = None
        if proposal is not None and decision.reason in ESCALATABLE:
            try:
                ticket = self._escalations.open_ticket(session_id, proposal, decision)
            except (OSError, TypeError, ValueError) as exc:
                decision = replace(
                    decision,
                    detail=decision.detail
                    + f" [escalation unavailable: {type(exc).__name__}: {exc}]",
                )
            else:
                self._record(
                    audit_mod.EVENT_ESCALATION,
                    {
                        "action": "opened",
                        "ticket_id": ticket.ticket_id,
                        "session_id": session_id,
                        "digest": ticket.digest,
                        "proposal_count": ticket.proposal_count,
                        "deny_reason": decision.reason,
                    },
                )
        return GateResponse(
            allowed=False,
            error=decision.detail,
            decision=decision,
            ticket=ticket,
            audit_seq=record["seq"],
        )

    def _permit(
        self,
        decision: Decision,
        grant: Grant,
        proposal: ToolProposal,
        signals: dict[str, Signal] | None = None,
    ) -> GateResponse:
        # Precondition: dispatch step 6 refuses without an executor, and it
        # is the only caller — nothing reaches execution unconfined. Bound
        # to a local (attribute narrowing would not survive the calls
        # below) and raised explicitly: an `assert` vanishes under
        # `python -O`, and a control that can be optimized away is not a
        # control (G11 review F4).
        executor = self._executor
        if executor is None:
            raise AssertionError(
                "reached execution without an executor — dispatch step 6 "
                "is the only caller and must have refused first")
        # This write is the gate on execution, not a note taken alongside it.
        # If it raises, AuditWriteFailure propagates out of dispatch and the
        # tool below is never reached.
        record = self._record(
            audit_mod.EVENT_DECISION,
            {
                "session_id": grant.session_id,
                "grant_jti": grant.jti,
                "grant_type": grant.typ,
                "decision": decision.as_dict(),
                "proposal": proposal.log_dict(),
                "digest": proposal.digest(),
                "signals": _signals_as_dict(signals),
                # "Authorized but flagged" is the graduated-response middle
                # rung: it runs, and it is marked for a human to look at.
                # `risk_flagged`, not `flagged`: an unwired or unavailable lane
                # is recorded above but does not mark every action for review.
                "loud": decision.risk_flagged,
            },
        )

        # Past this point the action has happened and cannot be taken back, so
        # a failure to write the *outcome* record must not be reported as a
        # refusal — that would be a different lie from the one we are avoiding.
        # The authorization record above is already durable, so the trail still
        # shows what was permitted; what goes missing is how it turned out.
        #
        # Per-action confinement (G03): every execution runs under a spec
        # derived from this action, never the policy-wide standing spec.
        # Sessions clamp into their granted scopes (shell actions clamp
        # against the file scopes too, since operands and cwd match those —
        # same layers the PDP checked); one-shots are explicitly unclamped
        # (the operator approved these exact paths, and step 6b already
        # refused trusted-covering ones — `for_action` re-checks as backstop).
        # `for_action` raising here means the deployment contradicts itself
        # (clean at start, overlapping now — only a hand-built PEP can do
        # that): it propagates, fail-closed and loud.
        if grant.is_oneshot:
            clamp_to = None
        elif proposal.tool == "shell.exec":
            clamp_to = [
                s.target for s in grant.scopes
                if s.tool in ("shell.exec", "fs.read", "fs.write")
            ]
        else:
            clamp_to = [
                s.target for s in grant.scopes if s.tool == proposal.tool
            ]
        # Last look before the tool runs: the revocation check in _dispatch
        # is milliseconds old by now, and revocation is the incident
        # response — an operator pulling a session mid-flight must win.
        # Refusing here writes a SECOND decision record (same digest): the
        # trail shows allow-then-revoked, which is what happened. Residual:
        # microseconds between this read and the exec; holding the lock
        # across the run instead would stall revocation behind long tools.
        if self._revocations is not None and self._revocations.revoked(
                grant.session_id, grant.jti):
            return self._refuse(
                deny(DenyReason.GRANT_REVOKED,
                     f"session {grant.session_id} (grant {grant.jti}) was "
                     "revoked after authorization and before execution — "
                     "the tool never ran"),
                session_id=grant.session_id,
                proposal=proposal,
                raw=proposal.as_dict(),
                signals=signals,
            )
        try:
            sandbox = executor.sandbox.for_action(
                proposal, clamp_to=clamp_to)
        except SandboxUnavailable as exc:
            # The action's spec failed preflight (malformed artifact): deny
            # like any other unconfinable action rather than letting a
            # builder bug escape as a traceback out of what should be a
            # total function.
            return self._refuse(
                deny(
                    DenyReason.SANDBOX_UNAVAILABLE,
                    "the action's sandbox failed its confinement check, so "
                    f"this action cannot be confined and will not run: {exc}",
                ),
                session_id=grant.session_id,
                proposal=proposal,
                raw=proposal.as_dict(),
                signals=signals,
            )
        except IsolationError as exc:
            # The derived spec touches trusted state (deployment bug or a
            # post-check race): same class as step 6b's refusal — no human
            # approval can reach trusted state, so no ticket either
            # (G11 review F3). NOT_ESCALATABLE, not SANDBOX_UNAVAILABLE:
            # misattributing a deployment bug to the sandbox is exactly
            # what the from_paths comment warns against.
            return self._refuse(
                deny(
                    DenyReason.NOT_ESCALATABLE,
                    "the action's sandbox spec touches trusted state "
                    f"({exc}) — fix the deployment; this cannot be approved",
                ),
                session_id=grant.session_id,
                proposal=proposal,
                raw=proposal.as_dict(),
                signals=signals,
            )
        try:
            result = executor.run(
                proposal, dict(decision.obligations), sandbox=sandbox
            )
        except Exception as exc:  # noqa: BLE001 - never lose the execution record
            incomplete = self._record_outcome(
                {
                    "session_id": grant.session_id,
                    "digest": proposal.digest(),
                    "tool": proposal.tool,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "loud": True,
                }
            )
            return GateResponse(
                allowed=True,
                ok=False,
                error=f"tool raised {type(exc).__name__}: {exc}",
                decision=decision,
                audit_seq=record["seq"],
                audit_incomplete=incomplete,
            )

        incomplete = self._record_outcome(
            {
                "session_id": grant.session_id,
                "digest": proposal.digest(),
                "tool": proposal.tool,
                "ok": result.ok,
                # The tool's summary, not its output. See tools.ToolResult.
                "summary": result.summary,
                "error": result.error[:512] if result.error else "",
                "loud": decision.risk_flagged,
            }
        )
        error = result.error
        if incomplete:
            error = (
                "[audit incomplete: the action ran, but its outcome could not "
                f"be recorded]\n{error}"
            )
        return GateResponse(
            allowed=True,
            ok=result.ok,
            output=result.output,
            error=error,
            decision=decision,
            audit_seq=record["seq"],
            audit_incomplete=incomplete,
        )

    def _record_outcome(self, body: dict[str, Any]) -> bool:
        """Log a post-action outcome. Returns True if the write failed.

        Deliberately does not raise: the caller cannot un-run what already ran,
        and pretending otherwise would misreport reality to the agent.
        """
        try:
            self._record(audit_mod.EVENT_EXECUTION, body)
            return False
        except AuditWriteFailure:
            return True


PEP = PolicyEnforcementPoint
