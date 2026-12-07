"""Tail truncation: what the checkpoint catches, and what it still cannot.

The hash chain detects edits, deletions and reorders in the middle of the log,
because every later record commits to the earlier ones. It cannot detect a clean
truncation — lop records off the end and the remainder is a self-consistent
chain. The evidence that something was removed was in the removed part.

So the attestation comes from outside the file: the operator signs the head, and
that signature is checked on every verify.

The last test in this file asserts the *remaining* gap rather than pretending it
is closed.
"""

from __future__ import annotations

import json

import pytest

from safety_gate.audit import (
    AuditLog,
    Checkpoint,
    CheckpointStore,
    sign_head,
    verify_checkpoint,
)
from safety_gate.keys import ensure_keypair, load_private_key, load_public_key


@pytest.fixture
def keys(tmp_path):
    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    return load_private_key(key_dir), load_public_key(key_dir)


@pytest.fixture
def log(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    for i in range(6):
        log.append("decision", {"n": i, "loud": False})
    return log


def _truncate(log: AuditLog, keep: int) -> None:
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:keep]) + "\n")


# ----------------------------------------------------------- the gap it closes

def test_truncation_leaves_the_chain_intact_but_fails_the_checkpoint(log, keys):
    """The whole point, in one test."""
    private, public = keys
    checkpoint = sign_head(log, private)
    assert checkpoint.seq == 6

    _truncate(log, 3)

    # The chain itself still verifies — this is exactly why it is not enough.
    assert log.verify().ok is True

    result = verify_checkpoint(log, checkpoint, public)
    assert result.ok is False
    assert "truncated" in result.detail
    assert "3" in result.detail


def test_a_rewritten_history_below_the_checkpoint_is_caught(log, keys):
    private, public = keys
    checkpoint = sign_head(log, private)

    # Rebuild a *fresh, internally valid* chain of the same length — the tamper
    # a careful attacker would make, since a naive edit breaks the chain.
    forged = AuditLog(log.path.parent / "forged.log")
    for i in range(6):
        forged.append("decision", {"n": i, "loud": False, "tampered": True})
    log.path.write_text(forged.path.read_text())

    assert log.verify().ok is True
    result = verify_checkpoint(log, checkpoint, public)
    assert result.ok is False
    assert "history was rewritten" in result.detail


def test_a_forged_checkpoint_file_is_rejected(log, keys):
    """The checkpoint is only worth its signature. Editing it to claim a
    shorter log must not work."""
    private, public = keys
    checkpoint = sign_head(log, private)
    _truncate(log, 3)

    forged = Checkpoint(seq=3, hash=checkpoint.hash, signed_at=checkpoint.signed_at,
                        signature=checkpoint.signature)
    result = verify_checkpoint(log, forged, public)
    assert result.ok is False
    assert "signature is not valid" in result.detail


def test_a_checkpoint_signed_by_another_key_is_rejected(log, tmp_path, keys):
    _, public = keys
    other = tmp_path / "attacker"
    ensure_keypair(other)
    checkpoint = sign_head(log, load_private_key(other))
    result = verify_checkpoint(log, checkpoint, public)
    assert result.ok is False
    assert "signature is not valid" in result.detail


def test_an_untouched_log_passes(log, keys):
    private, public = keys
    result = verify_checkpoint(log, sign_head(log, private), public)
    assert result.ok is True
    assert "holds" in result.detail


def test_records_added_after_the_checkpoint_are_reported_as_unattested(log, keys):
    private, public = keys
    checkpoint = sign_head(log, private)
    log.append("decision", {"n": 99, "loud": False})

    result = verify_checkpoint(log, checkpoint, public)
    assert result.ok is True
    assert "not yet attested" in result.detail


# ------------------------------------------------------------ store behaviour

def test_checkpoint_round_trips(tmp_path, log, keys):
    private, _ = keys
    store = CheckpointStore(tmp_path / "cp")
    original = sign_head(log, private)
    store.save(original)
    assert store.load() == original


def test_a_missing_checkpoint_over_records_fails_closed(tmp_path, log, keys):
    """Deleting the checkpoint file must not silently blind truncation
    detection while verify keeps passing. Records with no attestation fail;
    the fix is to attest them, not to look away."""
    _, public = keys
    assert CheckpointStore(tmp_path / "absent").load() is None
    result = verify_checkpoint(log, None, public)
    assert result.ok is False
    assert "tail truncation undetectable" in result.detail
    assert "audit checkpoint" in result.detail


def test_an_empty_log_verifies_without_a_checkpoint(tmp_path, keys):
    """The one log with nothing to attest: zero records, zero exposure."""
    _, public = keys
    empty = AuditLog(tmp_path / "empty.log")
    result = verify_checkpoint(empty, None, public)
    assert result.ok is True
    assert "nothing to attest" in result.detail


def test_a_corrupt_checkpoint_file_is_an_error_not_an_absence(tmp_path):
    """A mangled checkpoint must fail loudly. Reading it as "absent" would
    let an attacker downgrade a signed attestation to no attestation with
    one file edit — and the old code then reported that as ok."""
    from safety_gate.audit import CheckpointError

    path = tmp_path / "cp"
    path.write_text("{not json")
    with pytest.raises(CheckpointError):
        CheckpointStore(path).load()


def test_refuses_to_checkpoint_an_empty_log(tmp_path, keys):
    private, _ = keys
    empty = AuditLog(tmp_path / "empty.log")
    with pytest.raises(ValueError, match="empty log"):
        sign_head(empty, private)


def test_the_checkpoint_file_is_not_world_readable(tmp_path, log, keys):
    private, _ = keys
    store = CheckpointStore(tmp_path / "cp")
    store.save(sign_head(log, private))
    assert (store.path.stat().st_mode & 0o777) == 0o600


# ---------------------------------------------------- the gap that remains

def test_truncating_only_unattested_records_is_still_undetectable(log, keys):
    """Stated as a test rather than as a caveat nobody reads.

    Records written after the last checkpoint have nothing vouching for them, so
    removing them leaves no trace. This is irreducible: checkpoint frequency is
    the size of the exposure window, and closing it entirely needs the head
    anchored somewhere the writer cannot reach at all.
    """
    private, public = keys
    checkpoint = sign_head(log, private)          # attests records 1..6
    log.append("decision", {"n": 7, "loud": True})  # unattested
    log.append("decision", {"n": 8, "loud": True})  # unattested

    _truncate(log, 6)                              # remove exactly those two

    assert log.verify().ok is True
    result = verify_checkpoint(log, checkpoint, public)
    assert result.ok is True, "this gap is real and is not claimed to be closed"


# ------------------------------------------------------------- rotation

def test_rotate_seals_and_continues_the_chain(tmp_path, keys):
    """Rotation archives under a fresh signature and starts a new chain
    linked to the sealed head. Both files verify independently."""
    import json as _json

    from safety_gate.audit import EVENT_ROTATION, AuditLog

    private, _ = keys
    log = AuditLog(tmp_path / "audit.log")
    for i in range(4):
        log.append("decision", {"n": i})
    checkpoint = sign_head(log, private)
    archive = tmp_path / "audit-old.log"
    record = log.rotate(archive, checkpoint)

    assert record["event"] == EVENT_ROTATION
    assert record["seq"] == 1
    assert record["body"]["prev_seq"] == 4
    assert record["body"]["checkpoint"]["signature"] == checkpoint.signature

    assert log.verify().ok is True
    assert AuditLog(archive).verify().ok is True
    assert log.append("decision", {"n": "new"})["seq"] == 2


def test_rotate_refuses_a_stale_checkpoint(tmp_path, keys):
    """Sealing under a signature that does not match the head would be
    self-service truncation with paperwork."""
    from safety_gate.audit import AuditLog

    private, _ = keys
    log = AuditLog(tmp_path / "audit.log")
    for i in range(3):
        log.append("decision", {"n": i})
    stale = sign_head(log, private)
    log.append("decision", {"n": "after"})
    with pytest.raises(ValueError, match="does not match the log head"):
        log.rotate(tmp_path / "arch.log", stale)
    assert log.verify().ok is True  # untouched


def test_rotate_refuses_an_empty_log(tmp_path, keys):
    from safety_gate.audit import AuditLog

    private, _ = keys
    other = AuditLog(tmp_path / "other.log")
    other.append("decision", {"n": 1})
    foreign = sign_head(other, private)
    log = AuditLog(tmp_path / "audit.log")
    with pytest.raises(ValueError, match="refusing to rotate an empty log"):
        log.rotate(tmp_path / "arch.log", foreign)
