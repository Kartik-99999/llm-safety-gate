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

GENESIS = "0" * 64

# Records the PEP writes. Kept as a closed vocabulary so the P1 dashboard has
# something stable to aggregate on.
EVENT_DECISION = "decision"        # every allow and every deny, without exception
EVENT_EXECUTION = "execution"      # what actually happened after an allow
EVENT_ESCALATION = "escalation"    # ticket opened / approved / rejected
EVENT_SESSION = "session"          # session opened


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
        """(seq, hash) of the last record, or (0, GENESIS) for an empty log."""
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            return 0, GENESIS
        window = min(size, 65536)
        fh.seek(size - window)
        chunk = fh.read()
        lines = [ln for ln in chunk.splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS
        last = json.loads(lines[-1])
        return int(last["seq"]), str(last["hash"])

    def records(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)

    def verify(self) -> VerifyResult:
        """Walk the chain. Reports the first record where it breaks."""
        expected_prev = GENESIS
        expected_seq = 1
        count = 0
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
        return VerifyResult(True, count, None, f"{count} records, chain intact")
