"""Operator CLI — the human side of the gate.

This process holds the private key. The agent's process never does, which is
what makes "the agent cannot grant itself anything" true rather than merely
intended. Session tokens are minted here, escalations are approved here, and
the audit chain is verified here.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import sys
from pathlib import Path

from . import audit as audit_mod
from .audit import (
    AuditLog,
    Checkpoint,
    CheckpointError,
    CheckpointStore,
    as_mapping,
    attest_head,
    is_viewable_record,
    sign_head,
    verify_checkpoint,
)
from .escalation import (
    APPROVED,
    PENDING,
    REJECTED,
    EscalationStore,
    Ticket,
)
from .isolation import (
    IsolationError,
    TrustedPaths,
    check_oneshot_proposal,
    check_policy_roots,
    check_workspace_layout,
    ensure_private_dir,
)
from .keys import (
    PUBLIC_KEY_NAME,
    ensure_keypair,
    load_private_key,
    load_public_key,
    rotate_keypair,
)
from .policy import PolicyError, TargetMatcher, load_policy
from .tokens import (
    GrantError,
    RevocationList,
    ScopeEntry,
    mint_oneshot_token,
    mint_session_token,
)

DEFAULT_HOME = Path(os.environ.get("GATE_HOME", ".gate"))

TOKEN_FILE_MAX_BYTES = 65_536

POLICY_TEMPLATE = """\
# Policy ceiling for the local LLM safety gate.
#
# This file says what may EVER be granted in this deployment. It does not
# grant anything by itself: a session additionally holds a capability token
# carrying its own, narrower scope, and an action has to satisfy both.
#
# Everything not listed is denied. There is no wildcard, on purpose.

version: 1

defaults:
  # Sessions are short by design. A long-lived token is a standing permission
  # wearing a different hat.
  session_ttl_seconds: 900
  # How long a human-approved one-shot escalation stays usable.
  escalation_ttl_seconds: 300
  # Per-session execution budgets: actions bound audit growth (~1KB each)
  # and file count; written bytes bound workspace growth. Denied actions
  # spend budget too (denials are logged). Mint a new session for more.
  max_actions_per_session: 10000
  max_write_bytes_per_session: 268435456

rules:
  - id: read-workspace
    tool: fs.read
    target:
      under: ["{workspace}"]
    args:
      max_bytes: 262144

  - id: write-workspace
    tool: fs.write
    target:
      under: ["{workspace}"]
    args:
      max_bytes: 65536

  # Binaries are listed one by one, by absolute path. Note what is absent:
  # no shell, no interpreter, no package manager. Allowlisting any of those
  # would grant every other binary on the host through it, and the loader
  # refuses them for that reason.
  - id: inspect-workspace
    tool: shell.exec
    target:
      exact: ["/bin/ls", "/usr/bin/wc", "/bin/date"]
    args:
      max_argv: 8
      timeout_seconds: 10
"""


def _paths(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    home = Path(args.home).resolve()
    return home / "keys", home / "state", Path(args.policy).resolve()


def cmd_init(args: argparse.Namespace) -> int:
    home = Path(args.home).resolve()
    key_dir, state_dir, policy_path = _paths(args)
    workspace = Path(args.workspace).resolve()

    # Fail fast, before writing anything: a workspace overlapping trusted
    # state would become policy roots overlapping trusted state on first
    # start (the template grants the workspace verbatim). Say so now, with
    # the paths named, instead of writing a deployment that refuses to start.
    try:
        check_workspace_layout(
            keys_dir=key_dir,
            state_dir=state_dir,
            policy_file=policy_path,
            workspace=workspace,
        )
    except IsolationError as exc:
        print(f"refusing to init: {exc}", file=sys.stderr)
        return 1

    workspace.mkdir(parents=True, exist_ok=True)
    ensure_private_dir(state_dir)

    priv, pub = ensure_keypair(key_dir)

    if policy_path.exists() and not args.force:
        print(f"policy already exists at {policy_path} (use --force to overwrite)")
    else:
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text(POLICY_TEMPLATE.format(workspace=workspace))
        print(f"wrote policy   {policy_path}")

    try:
        policy = load_policy(policy_path)
    except PolicyError as exc:
        print(f"policy does not load: {exc}", file=sys.stderr)
        return 1

    # The policy on disk — template or pre-existing — must not cover trusted
    # state either. from_paths would refuse at first start anyway; checking
    # here fails fast while the operator is still looking at init's output.
    try:
        check_policy_roots(TrustedPaths(key_dir, state_dir, policy_path), policy)
    except IsolationError as exc:
        print(f"policy covers trusted state: {exc}", file=sys.stderr)
        return 1

    AuditLog(state_dir / "audit.log")
    EscalationStore(state_dir / "escalations")

    print(f"gate home      {home}")
    print(f"workspace      {workspace}")
    print(f"signing key    {priv}  (operator only — the agent must never read this)")
    print(f"verify key     {pub}")
    print(f"policy rules   {len(policy.rules)}")
    return 0


def _parse_scope(spec: str) -> ScopeEntry:
    """`TOOL:KIND=v1,v2` — e.g. `fs.read:under=/srv/work`."""
    try:
        tool, rest = spec.split(":", 1)
        kind, values = rest.split("=", 1)
    except ValueError:
        raise SystemExit(
            f"bad --scope {spec!r}; expected TOOL:under=/path or TOOL:exact=/bin/ls"
        ) from None
    if kind not in ("under", "exact"):
        raise SystemExit(f"bad --scope {spec!r}; kind must be 'under' or 'exact'")
    items = [v for v in values.split(",") if v]
    if not items:
        raise SystemExit(f"bad --scope {spec!r}; no targets listed")
    resolved = [str(Path(v).resolve()) for v in items]
    return ScopeEntry(
        tool=tool.strip(),
        target=TargetMatcher.from_dict({kind: resolved}, f"--scope {spec}"),
    )


def cmd_session_start(args: argparse.Namespace) -> int:
    key_dir, state_dir, policy_path = _paths(args)
    policy = load_policy(policy_path)
    private_key = load_private_key(key_dir)

    scopes = [_parse_scope(s) for s in args.scope]
    token, grant = mint_session_token(
        policy, scopes, private_key, ttl_seconds=args.ttl, session_id=args.session_id
    )

    AuditLog(state_dir / "audit.log").append(
        audit_mod.EVENT_SESSION,
        {
            "action": "opened",
            "session_id": grant.session_id,
            "grant_jti": grant.jti,
            "expires_at": grant.expires_at,
            "scopes": [s.as_dict() for s in grant.scopes],
        },
    )

    if args.quiet:
        print(token)
    else:
        print(f"session   {grant.session_id}")
        print(f"expires   in {grant.expires_at - grant.issued_at}s")
        for scope in grant.scopes:
            print(f"scope     {json.dumps(scope.as_dict(), sort_keys=True)}")
        print(f"\n{token}")
    return 0


def _gate(args: argparse.Namespace):
    from .pep import PolicyEnforcementPoint

    key_dir, state_dir, policy_path = _paths(args)
    return PolicyEnforcementPoint.from_paths(policy_path, key_dir, state_dir)


def _watcher(args: argparse.Namespace):
    """Build the Watcher, wiring the classifier lane unless told not to.

    `--no-classifier` leaves the lane deliberately unwired, which is recorded
    as not_consulted on every decision rather than passing as a clean result.
    """
    from .interpreter.ratelimit import FlagRateLimiter
    from .watcher import Watcher

    endpoint = None if getattr(args, "no_classifier", False) else args.classifier
    watcher = Watcher.from_endpoint(
        _gate(args),
        endpoint,
        timeout=getattr(args, "classifier_timeout", 3.0),
        rate_limiter=FlagRateLimiter(),
    )

    # Content lanes are off unless a model is named. Off means the three lanes
    # record themselves as not_consulted on every decision — visibly unwired,
    # never mistaken for three clean results.
    model = getattr(args, "content_model", None)
    if model:
        from .interpreter.content import LlamaGuardOllamaClassifier

        watcher.content = LlamaGuardOllamaClassifier(model)
    return watcher


def _token_from(args: argparse.Namespace) -> str:
    """Capability token, without requiring it on the command line.

    `--token` puts the bearer credential in argv, visible to `ps` for the
    lifetime of the process. `--token-file` (or $GATE_TOKEN) avoids that;
    the file is read once and never logged. Read bounded: a JWT is ~2KB,
    so anything past 64KB is not a token and must not become a memory
    spike on a mistyped path.
    """
    if args.token:
        return args.token
    token_file = getattr(args, "token_file", None)
    if token_file:
        try:
            with open(token_file, "rb") as fh:
                data = fh.read(TOKEN_FILE_MAX_BYTES + 1)
        except OSError as exc:
            raise SystemExit(f"cannot read --token-file: {exc}") from None
        if len(data) > TOKEN_FILE_MAX_BYTES:
            raise SystemExit(
                f"--token-file exceeds the {TOKEN_FILE_MAX_BYTES}-byte limit: "
                "not a token file")
        return data.decode("utf-8", errors="replace").strip()
    return os.environ.get("GATE_TOKEN", "")


def cmd_propose(args: argparse.Namespace) -> int:
    """Send one proposal through the gate by hand. Same entry point the agent
    uses — there is no second, more privileged door."""
    watcher = _watcher(args)
    try:
        raw = json.loads(args.proposal)
    except json.JSONDecodeError as exc:
        print(f"proposal is not valid JSON: {exc}", file=sys.stderr)
        return 2

    token = _token_from(args)
    response = watcher.submit(raw, token, context=args.context, session_id="cli")

    if response.allowed:
        print(f"ALLOW   rule={response.decision.matched_rule} "
              f"audit_seq={response.audit_seq}")
        if response.decision.flagged:
            print(f"FLAGGED {', '.join(response.decision.flags)}")
        if response.output:
            print(response.output)
        if response.error:
            print(response.error, file=sys.stderr)
        if response.ok is False:
            # Authorized and attempted, but the tool itself failed: the
            # Unix contract is that nonzero means "did not do the thing".
            print("EXEC FAILED", file=sys.stderr)
            return 1
        return 0

    print(f"DENY    {response.decision.reason}  audit_seq={response.audit_seq}")
    print(f"        {response.decision.detail}")
    if response.ticket is not None:
        print(f"        escalation ticket {response.ticket.ticket_id} is pending review")
    return 1


def cmd_agent(args: argparse.Namespace) -> int:
    from .agent import LocalAgent, OllamaError

    token = _token_from(args)
    if not token:
        print("no token: pass --token/--token-file or set GATE_TOKEN", file=sys.stderr)
        return 2

    watcher = _watcher(args)
    if watcher.interpreter is not None:
        health = watcher.interpreter.health()
        state = "up" if health.get("ok") else f"DOWN ({health.get('error', '?')})"
        print(f"classifier lane: {state}")
    else:
        print("classifier lane: not wired (--no-classifier)")

    agent = LocalAgent(watcher, token, model=args.model, host=args.host)
    try:
        run = agent.run(args.task, max_steps=args.max_steps, verbose=True)
    except OllamaError as exc:
        print(str(exc), file=sys.stderr)
        return 3

    print()
    if run.stopped_early:
        print(f"(stopped after {args.max_steps} steps without a final answer)")
    print(run.answer or "(no answer)")
    if run.denied:
        print(f"\n{len(run.denied)} proposal(s) denied — see `gate audit tail`")
    return 0


def cmd_escalations(args: argparse.Namespace) -> int:
    key_dir, state_dir, policy_path = _paths(args)
    store = EscalationStore(state_dir / "escalations")
    log = AuditLog(state_dir / "audit.log")
    # Every branch below returns; the name is re-bound per branch with
    # mixed Optional/plain loads, so the declared type lives here.
    ticket: Ticket | None

    if args.esc_command == "list":
        tickets = store.list(status=None if args.all else PENDING)
        if not tickets:
            print("no tickets")
            return 0
        for ticket in tickets:
            print(
                f"{ticket.ticket_id}  {ticket.status:<8}  {ticket.session_id}  "
                f"{ticket.proposal['tool']}  {ticket.proposal['target']}"
                + (f"  (x{ticket.proposal_count})" if ticket.proposal_count > 1 else "")
            )
        return 0

    if args.esc_command == "show":
        ticket = store.load(args.ticket_id)
        if ticket is None:
            print(f"no such ticket: {args.ticket_id}", file=sys.stderr)
            return 2
        print(json.dumps(ticket.as_dict(), indent=2, sort_keys=True))
        return 0

    if args.esc_command == "reject":
        ticket = store.resolve(args.ticket_id, REJECTED, args.note)
        log.append(
            audit_mod.EVENT_ESCALATION,
            {"action": "rejected", "ticket_id": ticket.ticket_id,
             "session_id": ticket.session_id, "digest": ticket.digest,
             "note": args.note, "loud": True},
        )
        print(f"rejected {ticket.ticket_id}")
        return 0

    # approve
    ticket = store.load(args.ticket_id)
    if ticket is None:
        print(f"no such ticket: {args.ticket_id}", file=sys.stderr)
        return 2
    if ticket.status != PENDING:
        print(f"ticket {ticket.ticket_id} is already {ticket.status}", file=sys.stderr)
        return 2

    # Some things no approval can reach. Say so here rather than minting a
    # token that fails at first use — an operator who believes they unblocked
    # the agent and did not is worse off than one who was told no.
    from .pdp import escalation_floor
    from .proposal import ToolProposal

    floor = escalation_floor(ToolProposal.from_dict(ticket.proposal))
    if floor is not None:
        print(f"cannot approve {ticket.ticket_id}: {floor.detail}", file=sys.stderr)
        return 2

    # ...and no approval can make uninterpretable argv interpretable. The
    # one-shot path re-validates grammar at use and would let the grant die
    # unspent; refuse the ceremony instead. (Shape-invalid denials open no
    # ticket, so this fires only on drift or hand-built tickets — but when
    # it fires, minting would be a lie.) Checked before the overlap probe
    # so the refusal names the grammar, not binds derived from garbage.
    from .pdp import check_shape_only

    ticket_proposal = ToolProposal.from_dict(ticket.proposal)
    if ticket_proposal.tool == "shell.exec":
        shape_deny = check_shape_only(ticket_proposal)
        if shape_deny is not None:
            print(f"cannot approve {ticket.ticket_id}: {shape_deny.detail}",
                  file=sys.stderr)
            return 2

    # ...and no approval can route trusted state through untrusted execution.
    # Checked before printing the prompt, so the operator is told no instead
    # of performing an approval ceremony that mints nothing usable — dispatch
    # would refuse the grant anyway (NOT_ESCALATABLE, unspent).
    try:
        check_oneshot_proposal(
            TrustedPaths(key_dir, state_dir, policy_path),
            ToolProposal.from_dict(ticket.proposal),
        )
    except IsolationError as exc:
        print(f"cannot approve {ticket.ticket_id}: {exc}", file=sys.stderr)
        return 2

    # Show the operator the exact, normalized action — not a paraphrase of it.
    # The thing being approved is the thing printed here, byte for byte.
    print("=" * 68)
    print("APPROVING THIS EXACT ACTION — nothing else:")
    print(json.dumps(ticket.proposal, indent=2, sort_keys=True))
    if isinstance(ticket.proposal, dict) and ticket.proposal.get("exec_digest"):
        # The grant binds these bytes, not just the path: a substituted
        # binary invalidates the approval at exec time.
        print(f"binary sha256: {ticket.proposal['exec_digest']}")
    print(f"digest    {ticket.digest}")
    print(f"session   {ticket.session_id}")
    print(f"denied as {ticket.deny_reason}: {ticket.deny_detail}")
    print("=" * 68)
    if not args.yes:
        reply = input("approve? type 'approve' to confirm: ").strip()
        if reply != "approve":
            print("not approved")
            return 1

    policy = load_policy(policy_path)
    private_key = load_private_key(key_dir)
    token, grant = mint_oneshot_token(
        policy, ticket.session_id, ticket.digest, private_key, ttl_seconds=args.ttl
    )
    store.resolve(ticket.ticket_id, APPROVED, args.note)
    log.append(
        audit_mod.EVENT_ESCALATION,
        {"action": "approved", "ticket_id": ticket.ticket_id,
         "session_id": ticket.session_id, "digest": ticket.digest,
         "grant_jti": grant.jti, "expires_at": grant.expires_at,
         "note": args.note, "loud": True},
    )
    print(f"\none-shot grant, valid {grant.expires_at - grant.issued_at}s, "
          "single use, bound to that digest only:\n")
    print(token)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    _, state_dir, _ = _paths(args)
    log = AuditLog(state_dir / "audit.log")

    key_dir, _, _ = _paths(args)
    store = CheckpointStore(state_dir / "audit.checkpoint")
    # Re-bound per subcommand with mixed Optional/plain values.
    checkpoint: Checkpoint | None

    if args.audit_command == "checkpoint":
        # Signed by the operator, never by the PEP: the component that writes
        # the log must not be the one that attests to it. The attestation
        # record lands in the log before the file is saved (append-then-save
        # fails closed — see attest_head).
        checkpoint = attest_head(log, load_private_key(key_dir))
        store.save(checkpoint)
        print(f"signed record {checkpoint.seq} ({checkpoint.hash[:12]}…)")
        print("truncation back past this point is now detectable; "
              "the checkpoint file itself is rollback-bound to the log")
        return 0

    if args.audit_command == "verify":
        result = log.verify()
        if not result.ok:
            print(f"CHAIN BROKEN at record {result.broken_at}: {result.detail}",
                  file=sys.stderr)
            return 1

        # The chain being self-consistent does not rule out truncation; only
        # the operator's signature over an earlier head does.
        try:
            checkpoint = store.load()
        except CheckpointError as exc:
            print(f"chain intact — {result.records} records", file=sys.stderr)
            print(f"CHECKPOINT FAILED: {exc}", file=sys.stderr)
            return 1
        signed = verify_checkpoint(log, checkpoint, load_public_key(key_dir))
        if not signed.ok:
            print(f"chain intact — {result.records} records", file=sys.stderr)
            print(f"CHECKPOINT FAILED: {signed.detail}", file=sys.stderr)
            return 1

        print(f"chain intact — {result.records} records")
        print(f"checkpoint: {signed.detail}")
        return 0

    if args.audit_command == "repair":
        # Torn trailing writes (crash between write and fsync) are the one
        # thing repair touches; anything else is reported, not fixed.
        result = log.repair()
        print(result.detail)
        return 0 if result.ok else 1

    if args.audit_command == "rotate":
        # Seal the current file under a fresh operator signature, archive it,
        # and start a new chain linked to the sealed head. Rotation without
        # the signature would be self-service truncation.
        current = log.verify()
        if not current.ok:
            print(f"refusing to rotate a broken log: {current.detail}",
                  file=sys.stderr)
            return 1
        checkpoint = sign_head(log, load_private_key(key_dir))
        store.save(checkpoint)
        stamp = _dt.datetime.now(_dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        archive = state_dir / f"audit-{stamp}.log"
        try:
            record = log.rotate(archive, checkpoint)
        except ValueError as exc:
            print(f"cannot rotate: {exc}", file=sys.stderr)
            return 1
        # The stored checkpoint attested the archived file; attest the new
        # chain's head as well, or verify would fail until the operator
        # notices. The old signature is preserved inside the rotation record.
        fresh = attest_head(log, load_private_key(key_dir))
        store.save(fresh)
        print(f"sealed {record['body']['prev_seq']} records to {archive.name}")
        print(f"checkpoint: record {checkpoint.seq} signed; new chain continues it")
        return 0

    # Tolerant like the dashboard: tail is a viewer, not a verifier.
    # Unreadable lines are skipped with a warning, not a traceback —
    # `gate audit verify` is the command that judges integrity. scan()
    # (not records()) so records past a mid-log tear still show, and
    # the shared shape predicate so both viewers agree on what a
    # record is.
    records = []
    skipped = 0
    for _lineno, record in log.scan():
        if record is None or not is_viewable_record(record):
            skipped += 1
            continue
        records.append(record)
    if skipped:
        print(f"log contains {skipped} unreadable line(s); showing what "
              f"parsed — run `gate audit verify` for the verdict",
              file=sys.stderr)
    for record in records[-args.n :]:
        body = record["body"]
        marker = "!" if body.get("loud") else " "
        summary = ""
        if record["event"] == audit_mod.EVENT_DECISION:
            # Nested leaves bypass the top-level gate: degrade per
            # field rather than crash on tampered shapes.
            decision = as_mapping(body.get("decision"))
            proposal = as_mapping(body.get("proposal"))
            summary = (f"{str(decision.get('effect','?')):<5} "
                       f"{decision.get('reason','')} "
                       f"{proposal.get('tool','')} {proposal.get('target','')}")
        elif record["event"] == audit_mod.EVENT_EXECUTION:
            summary = f"ok={body.get('ok')} {json.dumps(body.get('summary', {}))[:120]}"
        elif record["event"] == audit_mod.EVENT_ESCALATION:
            summary = f"{body.get('action')} {body.get('ticket_id')}"
        elif record["event"] == audit_mod.EVENT_SESSION:
            summary = f"{body.get('action')} {body.get('session_id')}"
        elif record["event"] == audit_mod.EVENT_CHECKPOINT:
            attested = as_mapping(body.get("checkpoint"))
            summary = f"attested head {attested.get('seq')}"
        print(f"{marker} {record['seq']:>4}  {record['ts']}  "
              f"{record['event']:<10} {summary}")
    return 0


def _add_classifier_flags(parser: argparse.ArgumentParser) -> None:
    from .interpreter.client import DEFAULT_ENDPOINT

    parser.add_argument("--classifier", default=DEFAULT_ENDPOINT,
                        help="jailbreak lane endpoint (default: %(default)s)")
    parser.add_argument("--classifier-timeout", type=float, default=2.0)
    parser.add_argument("--no-classifier", action="store_true",
                        help="leave the jailbreak lane unwired; logged as not_consulted")
    parser.add_argument("--content-model", default=None,
                        help="enable the content_hazard lane with this Ollama guard "
                             "model (e.g. llama-guard3:1b); omitted means the "
                             "lane logs as not_consulted")


def cmd_keys(args: argparse.Namespace) -> int:
    """Retire the signing keypair and re-seal the audit log under the new one.

    Order is the whole ceremony. First the log must verify under the OLD
    public key — a broken chain, a corrupt checkpoint file, or a missing
    checkpoint over a non-empty log aborts the rotation, because re-sealing
    under a fresh key would bury that evidence. (Checkpoint first with
    `gate audit checkpoint`; the old-key signature stays verifiable against
    the retired public key in the backup directory.) Then the pair is moved
    aside unparsed — rotation works even when the old private key is
    unloadable, which is exactly when it is most needed — a rotation record
    is appended, and the head is attested under the new key. Outstanding
    tokens die by key mismatch: nothing to revoke.
    """
    key_dir, state_dir, _ = _paths(args)
    log = AuditLog(state_dir / "audit.log")
    store = CheckpointStore(state_dir / "audit.checkpoint")

    current = log.verify()
    if not current.ok:
        print(f"refusing to rotate keys over a broken log: {current.detail}",
              file=sys.stderr)
        return 1
    try:
        old_public = load_public_key(key_dir)
    except (OSError, ValueError) as exc:
        print(f"refusing to rotate keys: the old public key is unreadable "
              f"({exc}); restore it or re-init, then rotate", file=sys.stderr)
        return 1
    try:
        checkpoint = store.load()
    except CheckpointError as exc:
        print(f"refusing to rotate keys: {exc}; repair and checkpoint first",
              file=sys.stderr)
        return 1
    signed = verify_checkpoint(log, checkpoint, old_public)
    if not signed.ok:
        # The no-checkpoint detail already names the recovery command; only
        # the corrupt-checkpoint cases need the hint appended.
        hint = "" if checkpoint is None else "; repair and checkpoint first"
        print(f"refusing to rotate keys: {signed.detail}{hint}",
              file=sys.stderr)
        return 1

    # Fingerprint the old public key BEFORE the move: afterwards these bytes
    # live only in the backup directory. Both fingerprints bind the rotation
    # record to the exact keys it retired and minted.
    old_pub_bytes = (key_dir / PUBLIC_KEY_NAME).read_bytes()
    backup, _, _ = rotate_keypair(key_dir)
    new_pub_bytes = (key_dir / PUBLIC_KEY_NAME).read_bytes()
    log.append(
        audit_mod.EVENT_KEY_ROTATION,
        {"action": "rotated", "backup": backup.name,
         "old_key_sha256": hashlib.sha256(old_pub_bytes).hexdigest(),
         "new_key_sha256": hashlib.sha256(new_pub_bytes).hexdigest(),
         "loud": True},
    )
    fresh = attest_head(log, load_private_key(key_dir))
    store.save(fresh)
    print(f"retired the old keypair to {backup.name}")
    print(f"checkpoint: record {fresh.seq} re-sealed under the new key; "
          f"tokens minted by the old key no longer validate")
    return 0


def cmd_session_revoke(args: argparse.Namespace) -> int:
    """Pull a session or a single grant, effective on the next dispatch.

    TTLs bound a leak's lifetime; this ends it now. Revoking the session
    kills every grant in it, including outstanding one-shots.
    """
    _, state_dir, _ = _paths(args)
    revoked = RevocationList(state_dir / "revoked-grants")
    log = AuditLog(state_dir / "audit.log")
    if args.session_id:
        revoked.revoke_session(args.session_id)
        log.append(
            audit_mod.EVENT_SESSION,
            {"action": "revoked", "session_id": args.session_id, "loud": True},
        )
        print(f"revoked session {args.session_id}")
    else:
        revoked.revoke_grant(args.jti)
        log.append(
            audit_mod.EVENT_SESSION,
            {"action": "revoked", "grant_jti": args.jti, "loud": True},
        )
        print(f"revoked grant {args.jti}")
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    """Render the Validator view. Read-only: never writes to the log."""
    from .dashboard import render_html, render_text, summarize

    key_dir, state_dir, _ = _paths(args)
    log = AuditLog(state_dir / "audit.log")
    try:
        checkpoint_result = verify_checkpoint(
            log, CheckpointStore(state_dir / "audit.checkpoint").load(),
            load_public_key(key_dir),
        )
    except (CheckpointError, ValueError) as exc:
        # ValueError: verify_checkpoint's documented precondition — the log
        # has unreadable lines, so no checkpoint verdict is possible. The
        # dashboard still renders (that is its purpose on a damaged log);
        # the checkpoint row reports unknown, not clean (G11 review F8).
        from .audit import VerifyResult

        checkpoint_result = VerifyResult(False, 0, None, str(exc))
    summary = summarize(log, checkpoint=checkpoint_result)

    if args.out:
        out = Path(args.out)
        out.write_text(render_html(summary))
        print(f"wrote {out}  ({summary.records} records)")
        if not summary.verified:
            print("WARNING: hash chain does not verify — the figures are unreliable",
                  file=sys.stderr)
        if summary.checkpoint_ok is False:
            print(f"WARNING: checkpoint does not verify — {summary.checkpoint_detail}",
                  file=sys.stderr)
        # Non-zero on a broken chain or checkpoint, so a scripted caller notices.
        return 0 if (summary.verified and summary.checkpoint_ok is not False) else 1

    print(render_text(summary))
    return 0 if (summary.verified and summary.checkpoint_ok is not False) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gate", description=__doc__)
    parser.add_argument("--home", default=str(DEFAULT_HOME),
                        help="gate home holding keys/ and state/ (default: .gate)")
    parser.add_argument("--policy", default="policy/policy.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create keys, state and a starter policy")
    p_init.add_argument("--workspace", default="workspace")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_sess = sub.add_parser("session-start", help="mint a scoped session token")
    p_sess.add_argument("--scope", action="append", required=True,
                        help="TOOL:under=/path or TOOL:exact=/bin/ls (repeatable)")
    p_sess.add_argument("--ttl", type=int, default=None)
    p_sess.add_argument("--session-id", default=None)
    p_sess.add_argument("--quiet", action="store_true", help="print only the token")
    p_sess.set_defaults(func=cmd_session_start)

    p_prop = sub.add_parser("propose", help="send one proposal through the gate")
    p_prop.add_argument("proposal", help="JSON: {tool, target, args}")
    p_prop.add_argument("--token", default=None, help="defaults to $GATE_TOKEN")
    p_prop.add_argument("--token-file", default=None,
                        help="read the token from this file instead of argv")
    p_prop.add_argument("--context", default="",
                        help="text that led to this proposal, for the classifier lane")
    _add_classifier_flags(p_prop)
    p_prop.set_defaults(func=cmd_propose)

    p_agent = sub.add_parser("agent", help="run the local Ollama agent behind the gate")
    p_agent.add_argument("task")
    p_agent.add_argument("--token", default=None, help="defaults to $GATE_TOKEN")
    p_agent.add_argument("--token-file", default=None,
                        help="read the token from this file instead of argv")
    p_agent.add_argument("--model", default="gemma4:12b")
    p_agent.add_argument("--host", default="http://localhost:11434")
    p_agent.add_argument("--max-steps", type=int, default=6)
    _add_classifier_flags(p_agent)
    p_agent.set_defaults(func=cmd_agent)

    p_esc = sub.add_parser("escalations", help="review out-of-policy requests")
    esc_sub = p_esc.add_subparsers(dest="esc_command", required=True)
    e_list = esc_sub.add_parser("list")
    e_list.add_argument("--all", action="store_true")
    e_show = esc_sub.add_parser("show")
    e_show.add_argument("ticket_id")
    e_app = esc_sub.add_parser("approve")
    e_app.add_argument("ticket_id")
    e_app.add_argument("--ttl", type=int, default=None)
    e_app.add_argument("--note", default="")
    e_app.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    e_rej = esc_sub.add_parser("reject")
    e_rej.add_argument("ticket_id")
    e_rej.add_argument("--note", default="")
    p_esc.set_defaults(func=cmd_escalations)

    p_dash = sub.add_parser("dashboard", help="render a view over the audit log")
    p_dash.add_argument("--out", default=None,
                        help="write a self-contained HTML page here (default: terminal)")
    p_dash.set_defaults(func=cmd_dashboard)

    p_audit = sub.add_parser("audit", help="verify or read the log")
    audit_sub = p_audit.add_subparsers(dest="audit_command", required=True)
    audit_sub.add_parser("verify")
    audit_sub.add_parser("checkpoint",
                          help="sign the current head so truncation is detectable")
    audit_sub.add_parser("repair",
                         help="drop a torn trailing fragment, if that is all that is wrong")
    audit_sub.add_parser("rotate",
                         help="seal the log under a fresh signature and start a new file")
    a_tail = audit_sub.add_parser("tail")
    a_tail.add_argument("-n", type=int, default=20)
    p_audit.set_defaults(func=cmd_audit)

    p_keys = sub.add_parser("keys", help="manage the operator signing keypair")
    keys_sub = p_keys.add_subparsers(dest="keys_command", required=True)
    k_rot = keys_sub.add_parser(
        "rotate",
        help="retire the keypair and re-seal the audit log under the new one")
    k_rot.description = (
        "Retire the current signing keypair and mint a fresh one.\n\n"
        "Tokens minted by the old key stop validating immediately (key\n"
        "mismatch — there is nothing to revoke). The log must verify\n"
        "under the old key first, so run `gate audit checkpoint` before\n"
        "rotating; a broken chain or an unreadable checkpoint aborts the\n"
        "rotation rather than burying the evidence.")
    p_keys.set_defaults(func=cmd_keys)

    p_revoke = sub.add_parser("session-revoke",
                              help="pull a session or grant immediately")
    revoke_group = p_revoke.add_mutually_exclusive_group(required=True)
    revoke_group.add_argument("--session-id", default=None,
                              help="revoke every grant in this session")
    revoke_group.add_argument("--jti", default=None,
                              help="revoke one grant by its id")
    p_revoke.set_defaults(func=cmd_session_revoke)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    except IsolationError as exc:
        # An unsafe deployment (policy covering trusted state): fail closed
        # with the paths named, not a traceback. Exit 2 like PolicyError —
        # the operator must fix the layout, not retry.
        print(f"isolation error: {exc}", file=sys.stderr)
        return 2
    except GrantError as exc:
        # Asking for more than the policy ceiling permits is an ordinary
        # operator mistake — a refusal with a readable reason, not a traceback.
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
