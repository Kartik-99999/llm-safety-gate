"""The path out of a denial that does not involve widening the policy.

Without one of these, a session that hits a legitimate edge case has two
options: give up, or have someone edit `policy.yaml`. The second is how a
narrow allowlist becomes a broad one — not through a bad decision, but through
a series of individually reasonable ones under time pressure. That is the
JadePuffer failure in §9 arriving by a slower route.

So: a denial opens a ticket. A human looks at it out of band and, if they agree,
mints a grant for *that one proposal* — single-use, expiring in minutes, bound
to the proposal's digest. Approving an action is never the same as approving
the tool that performs it.

Two properties the store is responsible for:

- The agent cannot approve anything. Approval happens in the operator CLI, a
  separate process that holds the signing key; the agent's process holds only
  the public key and can at most write a ticket here.
- Re-proposing a denied action does not create a second ticket. Otherwise an
  agent in a retry loop buries the operator in identical requests, and the one
  that matters is the one nobody reads.
"""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .decision import Decision
from .isolation import fsync_dir
from .proposal import ToolProposal

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"


@dataclass
class Ticket:
    ticket_id: str
    session_id: str
    digest: str
    proposal: dict[str, Any]
    deny_reason: str
    deny_detail: str
    created_at: int
    status: str = PENDING
    resolved_at: int | None = None
    note: str = ""
    proposal_count: int = 1
    flags: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "session_id": self.session_id,
            "digest": self.digest,
            "proposal": self.proposal,
            "deny_reason": self.deny_reason,
            "deny_detail": self.deny_detail,
            "created_at": self.created_at,
            "status": self.status,
            "resolved_at": self.resolved_at,
            "note": self.note,
            "proposal_count": self.proposal_count,
            "flags": list(self.flags),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Ticket":
        return cls(
            ticket_id=raw["ticket_id"],
            session_id=raw["session_id"],
            digest=raw["digest"],
            proposal=raw["proposal"],
            deny_reason=raw["deny_reason"],
            deny_detail=raw["deny_detail"],
            created_at=int(raw["created_at"]),
            status=raw.get("status", PENDING),
            resolved_at=raw.get("resolved_at"),
            note=raw.get("note", ""),
            proposal_count=int(raw.get("proposal_count", 1)),
            flags=list(raw.get("flags", [])),
        )


class EscalationStore:
    """One JSON file per ticket. A directory listing is a perfectly good queue
    at this scale, and it means an operator can read the pending set with `ls`
    and `cat` when the CLI is the thing that is broken."""

    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _exclusive(self):
        """Serialize find-then-create across threads and processes.

        Without this, two denials of the same action racing each other both see
        no pending ticket and both create one — with different random ids, so
        the deduplication silently stops working under exactly the condition it
        exists for: an agent retrying fast.

        Held only by the public entry points. `_save` deliberately does not take
        it, because it is called from inside this lock and flock on a second
        descriptor would deadlock rather than nest.
        """
        lock_path = self.dir / ".lock"
        with open(lock_path, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _path(self, ticket_id: str) -> Path:
        if "/" in ticket_id or ".." in ticket_id:
            raise ValueError(f"illegal ticket id {ticket_id!r}")
        return self.dir / f"{ticket_id}.json"

    def open_ticket(
        self, session_id: str, proposal: ToolProposal, decision: Decision
    ) -> Ticket:
        """Idempotent per (session, proposal digest), including under a race."""
        digest = proposal.digest()
        with self._exclusive():
            existing = self.find_pending(session_id, digest)
            if existing is not None:
                existing.proposal_count += 1
                self._save(existing)
                return existing
            return self._create(session_id, proposal, decision, digest)

    def _create(self, session_id, proposal, decision, digest) -> Ticket:
        ticket = Ticket(
            ticket_id=f"esc-{secrets.token_hex(4)}",
            session_id=session_id,
            digest=digest,
            proposal=proposal.as_dict(),
            deny_reason=decision.reason,
            deny_detail=decision.detail,
            created_at=int(time.time()),
            flags=list(decision.flags),
        )
        self._save(ticket)
        return ticket

    def find_pending(self, session_id: str, digest: str) -> Ticket | None:
        for ticket in self.list(status=PENDING):
            if ticket.session_id == session_id and ticket.digest == digest:
                return ticket
        return None

    def load(self, ticket_id: str) -> Ticket | None:
        path = self._path(ticket_id)
        if not path.exists():
            return None
        # Corrupt reads as absent, like list() skipping corrupt files: an
        # operator command (show/approve/reject) must report "no such
        # ticket", never traceback on damaged state. The file stays on
        # disk for forensics; nothing here deletes evidence.
        try:
            return Ticket.from_dict(json.loads(path.read_text()))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def list(self, status: str | None = None) -> list[Ticket]:
        out: list[Ticket] = []
        for path in sorted(self.dir.glob("esc-*.json")):
            try:
                ticket = Ticket.from_dict(json.loads(path.read_text()))
            except (OSError, ValueError, KeyError, TypeError):
                # TypeError: valid JSON that is not a mapping (a bare
                # `0` or `"x"`) — from_dict subscripts it. Skipped like
                # any other malformed entry, never fatal.
                continue
            if status is None or ticket.status == status:
                out.append(ticket)
        return sorted(out, key=lambda t: t.created_at)

    def resolve(self, ticket_id: str, status: str, note: str = "") -> Ticket:
        # Under the same lock as creation: "a decision is made once" has to hold
        # against two operators approving simultaneously, not just sequentially.
        with self._exclusive():
            ticket = self.load(ticket_id)
            if ticket is None:
                raise KeyError(f"no such ticket: {ticket_id}")
            if ticket.status != PENDING:
                raise ValueError(
                    f"ticket {ticket_id} is already {ticket.status}; a decision on "
                    "an escalation is made once"
                )
            ticket.status = status
            ticket.resolved_at = int(time.time())
            ticket.note = note
            self._save(ticket)
            return ticket

    def _save(self, ticket: Ticket) -> None:
        path = self._path(ticket.ticket_id)
        # A *unique* temp name. A shared one (path + ".tmp") races with itself:
        # two writers create it, the first renames it away, and the second's
        # os.replace fails with ENOENT on a file it thought it owned.
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.dir), prefix=f".{ticket.ticket_id}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(ticket.as_dict(), fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            fsync_dir(path)
        except BaseException:
            # Never leave a stray temp file behind to confuse a later listing.
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
