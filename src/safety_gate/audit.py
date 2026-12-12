"""Append-only, hash-chained audit log.

Written by the PEP and by nothing else. The agent never gets a handle on this
file, and no tool implementation can reach it. That is the whole lesson of the
Replit incident (§9): the agent's account of what it did is not evidence, and a
log the acting component can edit is not a log.

**Hash chain, and what it is honestly worth.** Each record commits to the one
before it, so an edit, deletion, or reordering anywhere in the file invalidates
every hash after it. That detects a partial tamper — someone quietly removing
the one line that recorded their denial. It does *not* stop an attacker who can
rewrite the entire file forward from the tamper point, and it provides no
non-repudiation: there is no signature here, only a chain. Closing that gap
means signing the head and anchoring it somewhere the writer cannot reach,
which is a P1 hardening step and is correctly scoped as one.

The reason to build the chain now rather than in P1 is narrower than paranoia:
a chain added later cannot attest to anything written before it existed, and
the historical record is the entire point of the log.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .isolation import fsync_dir

GENESIS = "0" * 64

# Records the PEP writes. Kept as a closed vocabulary so the P1 dashboard has
# something stable to aggregate on.
EVENT_DECISION = "decision"        # every allow and every deny, without exception
EVENT_EXECUTION = "execution"      # what actually happened after an allow
EVENT_ESCALATION = "escalation"    # ticket opened / approved / rejected
EVENT_SESSION = "session"          # session opened
EVENT_ROTATION = "rotation"        # this file continues a rotated-out predecessor
EVENT_CHECKPOINT = "checkpoint"    # operator attested the head (rollback bind)
EVENT_KEY_ROTATION = "key_rotation"  # signing keypair replaced


class CheckpointError(Exception):
    """A checkpoint file exists but cannot be trusted.

    Raised, not folded into "absent": a corrupt checkpoint and a missing one
    mean different things, and the latter must never be able to launder the
    former. Deleting or mangling the file to blind truncation detection is
    exactly the attack `verify_checkpoint` exists to catch.
    """


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def record_hash(record: dict[str, Any]) -> str:
    """Hash of everything except the hash field itself."""
    material = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(canonical(material).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    broken_at: int | None = None
    detail: str = ""


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            # 0600 from creation. Not a substitute for OS-level append-only
            # (chattr +a, or a separate writer with its own uid) — that is the
            # real control and it is a P1 item. This just keeps the file from
            # being casually world-writable.
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            fsync_dir(self.path)

    def append(self, event: str, body: dict[str, Any]) -> dict[str, Any]:
        """Seal one record onto the chain. Returns the sealed record.

        The lock is held across read-tail *and* write, so two processes cannot
        both build on the same `prev` and fork the chain.
        """
        with open(self.path, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                seq, prev = self._tail(fh)
                record: dict[str, Any] = {
                    "seq": seq + 1,
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z",
                    "event": event,
                    "prev": prev,
                    "body": body,
                }
                record["hash"] = record_hash(record)
                fh.write(canonical(record) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
                return record
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _tail(fh: Any) -> tuple[int, str]:
        """(seq, hash) of the last record, or (0, GENESIS) for an empty log.

        Walks backwards until the last *complete* line is in hand, however
        large the final record is. A fixed-size window here was a permanent
        fail-closed denial of service: one record bigger than the window made
        every later append raise in `json.loads` on a line fragment, so the
        PEP denied every subsequent action forever. Logs bricked that way
        heal as soon as they are opened with this code — there is nothing to
        repair, because the bytes were always fine.
        """
        raw = getattr(fh, "buffer", fh)  # binary view; text offsets are not bytes
        raw.seek(0, os.SEEK_END)
        size = raw.tell()
        if size == 0:
            return 0, GENESIS
        data = b""
        offset = size
        step = 65536
        while True:
            take = min(step, offset)
            raw.seek(offset - take)
            data = raw.read(take) + data
            offset -= take
            # The last line of the file is always complete — it ends at EOF.
            # What may be a fragment is the *first* line of the buffer, when
            # the window starts mid-record. So: drop trailing newlines, then
            # the last line is everything after the final newline — unless
            # there is no newline and more file remains above, in which case
            # the buffer holds only the tail of one giant record: read more.
            stripped = data.rstrip(b"\n")
            if not stripped:
                if offset == 0:
                    return 0, GENESIS
                step *= 2
                continue
            nl = stripped.rfind(b"\n")
            if nl == -1 and offset > 0:
                step *= 2
                continue
            last = json.loads(stripped[nl + 1 :].decode("utf-8"))
            return int(last["seq"]), str(last["hash"])

    def records(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            # Shared lock held for the whole iteration: without it a reader
            # can observe a half-flushed append and misreport a healthy log
            # as corrupt — or crash on a torn line instead of reporting it.
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
            try:
                for line in fh:
                    if line.strip():
                        yield json.loads(line)
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def verify(self) -> VerifyResult:
        """Walk the chain. Reports the first record where it breaks.

        Never raises on log content: an unreadable line is a failed
        verification with a line number, not an exception in the caller.
        """
        expected_prev = GENESIS
        expected_seq = 1
        count = 0
        lineno = 0
        try:
            for lineno, record in enumerate(self.records(), start=1):
                try:
                    if record.get("prev") != expected_prev:
                        return VerifyResult(
                            False, count, record.get("seq"),
                            f"record {record.get('seq')} (line {lineno}) chains to "
                            f"{record.get('prev')}, expected {expected_prev} — a "
                            "record before it was altered or removed",
                        )
                    if record.get("seq") != expected_seq:
                        return VerifyResult(
                            False, count, record.get("seq"),
                            f"line {lineno}: seq {record.get('seq')}, expected "
                            f"{expected_seq} — records were removed or reordered",
                        )
                    recomputed = record_hash(record)
                    if recomputed != record.get("hash"):
                        return VerifyResult(
                            False, count, record.get("seq"),
                            f"record {record.get('seq')} (line {lineno}) has been "
                            "edited: its contents do not match its own hash",
                        )
                except (TypeError, ValueError) as exc:
                    return VerifyResult(False, count, None, f"line {lineno}: {exc}")
                expected_prev = str(record["hash"])
                expected_seq += 1
                count += 1
        except (ValueError, UnicodeDecodeError, OSError) as exc:
            # Raised by the reader itself (a torn or non-JSON line), outside
            # any single record's field checks.
            return VerifyResult(
                False, count, None,
                f"line {lineno + 1}: unreadable record ({exc}); "
                "see `gate audit repair` if this is a torn trailing write",
            )
        return VerifyResult(True, count, None, f"{count} records, chain intact")

    def repair(self) -> VerifyResult:
        """Drop a torn trailing fragment, if — and only if — that is all that
        is wrong.

        A crash between `write` and `fsync` can leave a partial final line.
        That line fails to parse on every append, which would otherwise deny
        all future actions. Repair removes the unparseable tail and keeps
        every complete, chain-verified record. It refuses anything else: a
        log whose last line parses has nothing to repair, and a log whose
        earlier records do not verify is evidence of tampering, not of a
        torn write.
        """
        with open(self.path, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    raw = self.path.read_bytes()
                except OSError as exc:
                    return VerifyResult(False, 0, None, f"cannot read log: {exc}")
                if not raw.strip():
                    return VerifyResult(True, 0, None, "log is empty — nothing to repair")
                # Bytes throughout: decoding and re-encoding could shift the
                # truncation point on non-UTF-8 content.
                blines = raw.splitlines(keepends=True)
                try:
                    if blines[-1].strip():
                        json.loads(blines[-1])
                except ValueError:
                    pass  # torn tail — the one case repair handles
                else:
                    return VerifyResult(
                        True, len([ln for ln in blines if ln.strip()]), None,
                        "last record parses — nothing to repair",
                    )
                # The kept bytes are a strict prefix of the current content,
                # so truncate-in-place on the locked handle: one syscall, no
                # second fd, no window where the file is empty.
                kept = b"".join(blines[:-1])
                try:
                    fh.flush()
                    os.ftruncate(fh.fileno(), len(kept))
                    os.fsync(fh.fileno())
                except OSError as exc:
                    return VerifyResult(False, 0, None, f"cannot truncate log: {exc}")
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        result = self.verify()
        if not result.ok:
            return VerifyResult(
                False, result.records, result.broken_at,
                f"removed the torn tail but the remaining chain still fails: "
                f"{result.detail}",
            )
        return VerifyResult(
            True, result.records, None,
            f"removed one torn trailing fragment; {result.detail}",
        )

    def rotate(self, archive_path: str | Path, checkpoint: "Checkpoint") -> dict[str, Any]:
        """Seal this file and start a fresh chain linked to it.

        Rotation without attestation would be self-service truncation — the
        exact gap checkpoints exist to close. So rotate only seals a log
        whose head the operator has *just* signed: the checkpoint must match
        the current tail, and the fresh chain's first record carries the
        predecessor's name, sequence, hash, and signature. Both files verify
        independently afterwards, and the link between them is signed.
        """
        archive = Path(archive_path)
        archive.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                seq, head = self._tail(fh)
                if seq == 0:
                    raise ValueError("refusing to rotate an empty log")
                if checkpoint.seq != seq or checkpoint.hash != head:
                    raise ValueError(
                        "checkpoint does not match the log head — rotate seals "
                        "only an attested log"
                    )
                fh.flush()
                os.replace(self.path, archive)
                fsync_dir(archive)
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        fresh = AuditLog(self.path)
        return fresh.append(
            EVENT_ROTATION,
            {
                "prev_file": archive.name,
                "prev_seq": seq,
                "prev_hash": head,
                "checkpoint": checkpoint.as_dict(),
            },
        )


# ------------------------------------------------------------- checkpoints

@dataclass(frozen=True)
class Checkpoint:
    """An operator's signature over the log head at a point in time."""

    seq: int
    hash: str
    signed_at: int
    signature: str

    def as_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "hash": self.hash,
                "signed_at": self.signed_at, "signature": self.signature}

    def signing_material(self) -> bytes:
        return canonical({"seq": self.seq, "hash": self.hash,
                          "signed_at": self.signed_at}).encode("utf-8")


class CheckpointStore:
    """Closes the tail-truncation gap — as far as it can honestly be closed.

    The chain detects an edit, a deletion or a reorder anywhere in the middle,
    because every later record commits to it. What it cannot detect is a clean
    truncation: lop records off the end and what remains is a perfectly
    self-consistent chain. Nothing inside the file can fix that, because the
    evidence that something was removed was in the removed part.

    So the attestation has to come from outside the file. An operator signs the
    current head — sequence number and hash — with the key they already hold,
    and that signature is checked on every verify. Truncating back past a
    checkpoint now fails: the log no longer reaches the sequence number the
    operator signed for.

    **Signed by the operator, not by the PEP.** The PEP writes the log and holds
    only a public key; giving it a signing key so it could self-attest would
    mean a compromised PEP could forge its own history, which is the attacker
    this exists to catch. The operator CLI already holds the private key, so the
    attestation is made by the one component that is not the writer.

    **What it still does not cover, stated plainly:** records written *after*
    the last checkpoint are unattested and can be truncated undetectably. That
    is irreducible — nothing has vouched for them yet. Checkpoint frequency is
    therefore the size of the remaining window, and a deployment that checkpoints
    hourly has an hour of exposure. Anchoring the head somewhere the writer
    cannot reach at all (another host, append-only storage) remains the stronger
    control and is not this.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def load(self) -> "Checkpoint | None":
        """Load the checkpoint, or None if none was ever recorded.

        Raises CheckpointError if the file exists but is unreadable or
        malformed. "Corrupt" must never read as "absent": mangling the file
        is how you blind truncation detection, and verify must fail loudly
        on it rather than report a clean bill of health.
        """
        if not self.path.exists():
            return None
        try:
            raw = json.loads(self.path.read_text())
            return Checkpoint(
                seq=int(raw["seq"]), hash=str(raw["hash"]),
                signed_at=int(raw["signed_at"]), signature=str(raw["signature"]),
            )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise CheckpointError(
                f"checkpoint file {self.path} exists but cannot be trusted: {exc}"
            ) from exc

    def save(self, checkpoint: "Checkpoint") -> None:
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(checkpoint.as_dict(), fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        fsync_dir(self.path)


def sign_head(log: "AuditLog", private_key: Any) -> Checkpoint:
    """Sign the log's current head. Operator-side only."""
    with open(log.path, "rb") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
        try:
            seq, head = AuditLog._tail(fh)
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    if seq == 0:
        raise ValueError("refusing to checkpoint an empty log")
    checkpoint = Checkpoint(
        seq=seq, hash=head, signed_at=int(time.time()), signature=""
    )
    signature = private_key.sign(checkpoint.signing_material()).hex()
    return Checkpoint(seq=seq, hash=head, signed_at=checkpoint.signed_at,
                      signature=signature)


def attest_head(log: "AuditLog", private_key: Any) -> Checkpoint:
    """Sign the head AND record the attestation in the log. Operator-side.

    The checkpoint file alone cannot detect its own rollback — restoring
    an older file re-opens truncation below it. The attestation record
    binds file to log: `verify_checkpoint` fails when the file is older
    than the log's latest attested head. The record goes in BEFORE the
    caller saves the file (append-then-save): a crash between the two
    fails closed (stale file vs fresh attestation alarms until the next
    checkpoint), where the reverse order would fail open.
    """
    checkpoint = sign_head(log, private_key)
    log.append(EVENT_CHECKPOINT, {"checkpoint": checkpoint.as_dict()})
    return checkpoint


def latest_attestation(records: list[dict[str, Any]]) -> "Checkpoint | None":
    """Newest well-formed attestation in already-read records, or None.

    Parsing only — malformed entries are skipped, and the winner's
    SIGNATURE is checked by `verify_checkpoint` (which holds the public
    key), never trusted here. That check matters: without it an attacker
    who can append could plant attestation@999 and turn every verify
    into a false rollback alarm.
    """
    best: Checkpoint | None = None
    for record in records:
        if record.get("event") != EVENT_CHECKPOINT:
            continue
        raw = record.get("body", {}).get("checkpoint", {})
        try:
            candidate = Checkpoint(
                seq=int(raw["seq"]), hash=str(raw["hash"]),
                signed_at=int(raw["signed_at"]),
                signature=str(raw["signature"]))
        except (ValueError, KeyError, TypeError):
            continue
        if best is None or candidate.seq > best.seq:
            best = candidate
    return best


def verify_checkpoint(
    log: "AuditLog", checkpoint: Checkpoint | None, public_key: Any
) -> VerifyResult:
    """Is the log still consistent with what the operator signed?

    Three distinct failures, kept distinct because they mean different things:
    a bad signature means the checkpoint itself was forged; a short log means
    records were truncated; a hash mismatch means the history was rewritten.

    A fourth: no checkpoint at all over a non-empty log. That used to read as
    "ok, advisory" — which meant deleting the checkpoint file silently blinded
    truncation detection while verify kept exiting 0. Now it fails: the only
    log that verifies without a checkpoint is an empty one, which has nothing
    to attest to.
    """
    if checkpoint is None:
        count = sum(1 for _ in log.records())
        if count == 0:
            return VerifyResult(True, 0, None, "no records yet — nothing to attest")
        return VerifyResult(
            False, count, None,
            f"{count} record(s) with no checkpoint recorded — tail truncation "
            "undetectable. Run `gate audit checkpoint` to attest the head.",
        )

    try:
        public_key.verify(bytes.fromhex(checkpoint.signature), checkpoint.signing_material())
    except Exception:  # noqa: BLE001 - InvalidSignature and friends
        return VerifyResult(
            False, 0, checkpoint.seq,
            "checkpoint signature is not valid — the checkpoint file was altered",
        )

    records = list(log.records())
    if len(records) < checkpoint.seq:
        return VerifyResult(
            False, len(records), checkpoint.seq,
            f"log holds {len(records)} records but the operator signed for "
            f"{checkpoint.seq} — {checkpoint.seq - len(records)} were truncated",
        )

    at = records[checkpoint.seq - 1]
    if str(at.get("hash")) != checkpoint.hash:
        return VerifyResult(
            False, len(records), checkpoint.seq,
            f"record {checkpoint.seq} does not match the signed checkpoint — "
            "history was rewritten below it",
        )

    attested = latest_attestation(records)
    if attested is not None:
        try:
            public_key.verify(bytes.fromhex(attested.signature),
                              attested.signing_material())
        except Exception:  # noqa: BLE001 - InvalidSignature and friends
            return VerifyResult(
                False, len(records), checkpoint.seq,
                f"log record attests head {attested.seq} but the attestation "
                "signature is not valid — the rollback bind itself was forged",
            )
        if attested.seq > checkpoint.seq:
            return VerifyResult(
                False, len(records), checkpoint.seq,
                f"checkpoint file attests record {checkpoint.seq} but the log "
                f"holds a valid attestation of record {attested.seq} — the "
                "checkpoint file was rolled back (or a checkpoint run "
                "crashed between its record and its file: re-run "
                "`gate audit checkpoint`)",
            )

    unattested = len(records) - checkpoint.seq
    return VerifyResult(
        True, len(records), None,
        f"checkpoint at record {checkpoint.seq} holds"
        + (f"; {unattested} later record(s) not yet attested" if unattested else ""),
    )
