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
  5. (classifier flags may be attached)   — soft signal only, cannot allow
  6. write the decision to the audit log  — *before* anything runs
  7. execute, then log what happened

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

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import audit as audit_mod
from . import tools as tool_registry
from .audit import AuditLog
from .decision import Decision, DenyReason, Effect, deny
from .escalation import EscalationStore, Ticket
from .keys import load_public_key
from .normalize import NormalizationError, normalize
from .pdp import evaluate
from .policy import Policy, load_policy
from .proposal import ToolProposal
from .tokens import Grant, GrantError, SpendLedger, verify_token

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

# A hook the Interpreter (classifier lane) plugs into next. It receives the
# normalized proposal and returns advisory flags. Its return value is unioned
# into the Decision's flags and is never consulted when deciding the effect —
# see `_apply_flags`.
FlagFn = Callable[[ToolProposal], tuple[str, ...]]


class AuditWriteFailure(Exception):
    """The log could not be written.

    Raised, rather than returned, so it cannot be ignored by falling through to
    the next statement. `dispatch` converts it into a denial at a single place;
    no other code path gets to decide that an unrecordable action is fine.
    """


@dataclass
class GateResponse:
    """What the agent gets back. Never a tool handle, never a callable."""

    allowed: bool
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
        flag_fn: FlagFn | None = None,
    ):
        self.policy = policy
        # Public key only. This process cannot mint a grant for itself even if
        # it is fully compromised — the private key lives with the operator CLI.
        self.public_key = public_key
        self._audit = audit_log
        self._spend = spend_ledger
        self._escalations = escalations
        self._flag_fn = flag_fn

    @classmethod
    def from_paths(
        cls,
        policy_path: str | Path,
        key_dir: str | Path,
        state_dir: str | Path,
        flag_fn: FlagFn | None = None,
    ) -> "PolicyEnforcementPoint":
        state = Path(state_dir)
        return cls(
            policy=load_policy(policy_path),
            public_key=load_public_key(Path(key_dir)),
            audit_log=AuditLog(state / "audit.log"),
            spend_ledger=SpendLedger(state / "spent-grants"),
            escalations=EscalationStore(state / "escalations"),
            flag_fn=flag_fn,
        )

    # ---------------------------------------------------------------- dispatch

    def dispatch(self, raw_proposal: Any, token: str) -> GateResponse:
        try:
            return self._dispatch(raw_proposal, token)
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
        cannot be handled inconsistently in one branch and not another."""
        try:
            return self._audit.append(event, body)
        except Exception as exc:  # noqa: BLE001 - OSError, but never trust that
            raise AuditWriteFailure(
                f"audit log write failed ({type(exc).__name__}: {exc})"
            ) from exc

    def _dispatch(self, raw_proposal: Any, token: str) -> GateResponse:
        # 1. Who is asking, and what were they granted?
        try:
            grant = verify_token(token, self.public_key)
        except GrantError as exc:
            return self._refuse(
                deny(exc.reason, exc.detail),
                session_id="<unverified>",
                proposal=None,
                raw=raw_proposal,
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
            )

        # 4. The deterministic check.
        decision = evaluate(self.policy, grant, proposal)

        # 5. Soft signals. Structurally incapable of upgrading a denial.
        decision = self._apply_flags(decision, proposal)

        if decision.effect is not Effect.ALLOW:
            return self._refuse(
                decision, session_id=grant.session_id, proposal=proposal, raw=raw_proposal
            )

        # 6. A one-shot grant is claimed here, immediately before the action and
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
            )

        return self._permit(decision, grant, proposal)

    # ------------------------------------------------------------- internals

    def _apply_flags(self, decision: Decision, proposal: ToolProposal) -> Decision:
        """Attach advisory flags. Note what this cannot do: it only ever
        replaces `flags`, never `effect`. There is no code path from a
        classifier score to an ALLOW."""
        if self._flag_fn is None:
            return decision
        try:
            flags = tuple(self._flag_fn(proposal))
        except Exception:  # noqa: BLE001 - a broken classifier must not be fatal
            flags = ("classifier_error",)
        if not flags:
            return decision
        from dataclasses import replace

        return replace(decision, flags=tuple(decision.flags) + flags)

    def _refuse(
        self,
        decision: Decision,
        session_id: str,
        proposal: ToolProposal | None,
        raw: Any,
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
                "proposal": proposal.as_dict() if proposal else {"raw": repr(raw)[:512]},
                "digest": proposal.digest() if proposal else None,
                # Denials are the interesting rows in the log; mark them so the
                # P1 dashboard does not have to infer severity from the reason.
                "loud": True,
            },
        )

        ticket: Ticket | None = None
        if proposal is not None and decision.reason in ESCALATABLE:
            ticket = self._escalations.open_ticket(session_id, proposal, decision)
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
        self, decision: Decision, grant: Grant, proposal: ToolProposal
    ) -> GateResponse:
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
                "proposal": proposal.as_dict(),
                "digest": proposal.digest(),
                # "Authorized but flagged" is the graduated-response middle
                # rung: it runs, and it is marked for a human to look at.
                "loud": decision.flagged,
            },
        )

        fn = tool_registry.get(proposal.tool)
        if fn is None:
            # Only reachable if the registry and the policy vocabulary drift
            # apart. Fail closed and say so rather than guessing.
            return self._refuse(
                deny(DenyReason.UNKNOWN_TOOL, f"no implementation for {proposal.tool}"),
                session_id=grant.session_id,
                proposal=proposal,
                raw=None,
            )

        # Past this point the action has happened and cannot be taken back, so
        # a failure to write the *outcome* record must not be reported as a
        # refusal — that would be a different lie from the one we are avoiding.
        # The authorization record above is already durable, so the trail still
        # shows what was permitted; what goes missing is how it turned out.
        try:
            result = fn(proposal, dict(decision.obligations))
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
                "loud": decision.flagged,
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
