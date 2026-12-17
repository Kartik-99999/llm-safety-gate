"""Claims the comments make about concurrency, actually exercised.

Three properties are asserted in docstrings elsewhere in this codebase and were,
until this file, only ever tested one call at a time:

  * a one-shot escalation grant is single-use — "two concurrent dispatches
    cannot both spend it" (pep.py)
  * the audit chain cannot fork — the lock is held across read-tail *and* write
    so "two processes cannot both build on the same `prev`" (audit.py)
  * the spend ledger claims a jti atomically (tokens.py)

A single-threaded test cannot distinguish a correct lock from no lock at all,
which makes those three the easiest kind of claim to get wrong and never notice.
Each test below runs the operation from many workers at once and asserts the
invariant on the result rather than on timing.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor

from safety_gate.audit import AuditLog
from safety_gate.decision import DenyReason
from safety_gate.escalation import PENDING
from safety_gate.tokens import SpendLedger, mint_oneshot_token

WORKERS = 12


def _barrier_run(fn, workers: int = WORKERS):
    """Run `fn` from `workers` threads released as simultaneously as possible.

    The barrier matters: without it the pool tends to serialize and the test
    passes whether or not any locking exists.
    """
    barrier = threading.Barrier(workers)

    def worker(index: int):
        barrier.wait()
        return fn(index)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(worker, range(workers)))


# ------------------------------------------------- one-shot grants are one-shot

def test_concurrent_dispatches_cannot_both_spend_one_grant(harness):
    """The property that makes an escalation an escalation.

    If two racing dispatches could both redeem one approval, "single use" would
    mean "single use, usually" — and the operator approved one action, not N.
    """
    token = harness.session_token()
    proposal = {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}
    denied = harness.gate.dispatch(proposal, token)
    ticket = denied.ticket
    assert ticket is not None

    oneshot, _ = mint_oneshot_token(
        harness.policy, ticket.session_id, ticket.digest, harness.private_key
    )

    results = _barrier_run(lambda _: harness.gate.dispatch(proposal, oneshot))

    allowed = [r for r in results if r.allowed]
    spent = [r for r in results if not r.allowed
             and r.decision.reason == DenyReason.GRANT_SPENT.value]

    assert len(allowed) == 1, f"{len(allowed)} dispatches redeemed one grant"
    assert len(spent) == WORKERS - 1
    assert allowed[0].output.strip() == "do not read me"


def test_the_spend_ledger_claims_a_jti_exactly_once(tmp_path):
    ledger = SpendLedger(tmp_path / "spent")
    results = _barrier_run(lambda _: ledger.try_spend("the-same-jti"))
    assert sum(1 for r in results if r) == 1, "more than one worker claimed the jti"
    assert ledger.is_spent("the-same-jti") is True


def test_distinct_jtis_are_all_claimable_concurrently(tmp_path):
    """Control: the lock must serialize, not deadlock or drop writes."""
    ledger = SpendLedger(tmp_path / "spent")
    results = _barrier_run(lambda i: ledger.try_spend(f"jti-{i}"))
    assert all(results)
    for i in range(WORKERS):
        assert ledger.is_spent(f"jti-{i}")


# -------------------------------------------------------- the chain cannot fork

def test_concurrent_appends_do_not_fork_the_chain(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    _barrier_run(lambda i: log.append("decision", {"worker": i, "loud": False}))

    result = log.verify()
    assert result.ok, f"chain broken under concurrent append: {result.detail}"
    assert result.records == WORKERS


def test_concurrent_appends_produce_unique_sequential_numbers(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    _barrier_run(lambda i: log.append("decision", {"worker": i, "loud": False}))

    seqs = [r["seq"] for r in log.records()]
    assert seqs == list(range(1, WORKERS + 1)), "sequence numbers duplicated or skipped"


def test_every_concurrent_record_survives(tmp_path):
    """A dropped write would leave the chain valid and the record missing —
    the failure mode that looks like nothing went wrong."""
    log = AuditLog(tmp_path / "audit.log")
    _barrier_run(lambda i: log.append("decision", {"worker": i, "loud": False}))

    workers = sorted(r["body"]["worker"] for r in log.records())
    assert workers == list(range(WORKERS))


def test_no_line_is_interleaved_or_truncated(tmp_path):
    """Two writers appending at once must not produce a half-line. Each record
    has to be independently parseable."""
    log = AuditLog(tmp_path / "audit.log")
    _barrier_run(lambda i: log.append("decision", {"worker": i, "pad": "x" * 400,
                                                   "loud": False}))
    for line in log.path.read_text().splitlines():
        assert line.strip(), "blank line in the log"
        json.loads(line)  # raises if a write was torn


def test_the_chain_survives_concurrent_dispatch_through_the_gate(harness):
    """The same property end to end, with real dispatches rather than direct
    appends — each one writes a decision record and an execution record."""
    token = harness.session_token()
    proposal = {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}

    results = _barrier_run(lambda _: harness.gate.dispatch(proposal, token), workers=6)
    assert all(r.allowed for r in results)

    verified = harness.audit.verify()
    assert verified.ok, verified.detail
    seqs = [r["seq"] for r in harness.audit.records()]
    assert seqs == sorted(set(seqs)) == list(range(1, len(seqs) + 1))


# ------------------------------------------------------- escalation idempotency

def test_dispatches_started_after_revoke_are_all_denied(harness):
    """Revocation is durable and visible on return: every dispatch that
    starts after revoke() returns is denied. (Dispatches already past the
    pre-exec recheck still run — the documented µs residual, untestable by
    design and asserted nowhere.)"""
    token = harness.session_token(session_id="revoke-visibility")
    proposal = {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}
    assert harness.gate.dispatch(proposal, token).allowed is True

    harness.revocations.revoke_session("revoke-visibility")

    results = _barrier_run(lambda _: harness.gate.dispatch(proposal, token),
                           workers=6)
    assert all(not r.allowed for r in results)
    assert all(r.decision.reason == DenyReason.GRANT_REVOKED.value
               for r in results)


def test_budget_grants_never_exceed_the_cap(tmp_path):
    """Atomic check-and-reserve means the cap is exact under threads, not
    approximately respected: 120 attempts against a cap of 50 grant 50."""
    from safety_gate.budgets import SessionBudget

    budget = SessionBudget(tmp_path / "budget")
    results = _barrier_run(
        lambda _: [budget.try_reserve("s", 0, 50, 10 ** 9) is None
                   for _ in range(10)])
    assert sum(sum(1 for g in worker if g) for worker in results) == 50


def test_concurrent_checkpoint_saves_stay_parseable(tmp_path):
    """Concurrent checkpoints race last-writer-wins on the file; the file
    must always parse (atomic replace) and the chain must stay intact. A
    file-behind-log outcome reports rollback — the documented crash
    semantic, healed by re-running — and nothing else."""
    from safety_gate.audit import (
        CheckpointStore,
        attest_head,
        verify_checkpoint,
    )
    from safety_gate.keys import (
        ensure_keypair,
        load_private_key,
        load_public_key,
    )

    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    log = AuditLog(tmp_path / "audit.log")
    store = CheckpointStore(tmp_path / "audit.checkpoint")
    for i in range(4):
        log.append("note", {"i": i})

    def _checkpoint(_):
        store.save(attest_head(log, load_private_key(key_dir)))

    _barrier_run(_checkpoint, workers=6)
    assert log.verify().ok
    checkpoint = store.load()  # parses: replace is atomic
    result = verify_checkpoint(log, checkpoint, load_public_key(key_dir))
    assert result.ok or "rolled back" in result.detail


def test_concurrent_mixed_revokes_are_all_durable(tmp_path):
    """Sessions and grants revoked from racing threads all land: the
    loser of the race retries the read under the same lock, never drops
    its own entry."""
    from safety_gate.tokens import RevocationList

    revoked = RevocationList(tmp_path / "revoked")

    def _revoke(i):
        if i % 2:
            revoked.revoke_session(f"session-{i}")
        else:
            revoked.revoke_grant(f"jti-{i}")

    _barrier_run(_revoke)
    for i in range(WORKERS):
        if i % 2:
            assert revoked.revoked(f"session-{i}", "x") is True
        else:
            assert revoked.revoked("x", f"jti-{i}") is True


def test_concurrent_denials_of_one_action_open_one_ticket(harness):
    """The anti-spam property, under a race. If each racing denial opened its
    own ticket, an agent retrying in parallel would bury the operator — and the
    ticket that matters is the one nobody reads."""
    token = harness.session_token()
    proposal = {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}

    results = _barrier_run(lambda _: harness.gate.dispatch(proposal, token), workers=6)
    assert all(not r.allowed for r in results)

    pending = harness.escalations.list(status=PENDING)
    assert len(pending) == 1, f"{len(pending)} tickets opened for one action"
