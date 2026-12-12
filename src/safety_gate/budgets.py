"""Per-session execution budgets: action count and written bytes.

Per-action caps bound what one call can do; they say nothing about a
thousand calls. Ten thousand empty writes is ten thousand files and ten
megabytes of audit log — a slow disk-exhaustion vector no per-action cap
sees. So each session carries two cumulative budgets, reserved atomically
before the PDP even runs: one action slot, plus the proposed write's
bytes for `fs.write`.

Reserve-before-execute, and reserved even when execution later fails:
a crash between reservation and execution spends budget on nothing, and
a failed write still counts its bytes. Both over-count, which for a
budget is the fail-closed direction — and both are bounded by one
action's cost. The operator mints a fresh session for more.

Durable per-session files, because gate processes are short-lived: one
`propose` invocation per action means in-memory counters would reset on
every call. Same flock idiom as the spend ledger. Session ids are
operator-supplied (`--session-id`), so the filename is the id only when
it is path-safe, else a hash — a traversal string must land inside the
directory as an opaque name, never outside it.

A missing or corrupt record resets to the reservation being made. The
budget directory is trusted state (sealed from untrusted execution
since G02), so corruption means operator edit or disk fault, not attack
— and availability wins there. Files idle over a week are pruned
best-effort on each reservation (hygiene, not security: session count
is operator-bounded, so the directory cannot grow adversarially).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import time
from pathlib import Path

from .isolation import ensure_regular_file, fsync_dir

PRUNE_AFTER_SECONDS = 7 * 24 * 3600

_SAFE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


def _filename(session_id: str) -> str:
    if _SAFE_ID.match(session_id):
        return f"{session_id}.json"
    digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    return f"h-{digest}.json"


class SessionBudget:
    """Atomic check-and-reserve counters under `directory`."""

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def try_reserve(
        self,
        session_id: str,
        write_bytes: int,
        max_actions: int,
        max_write_bytes: int,
    ) -> str | None:
        """Reserve one action (+ `write_bytes` for writes). None = reserved;
        otherwise the denial detail and nothing was spent."""
        path = self.directory / _filename(session_id)
        self._prune()
        try:
            fh = open(path, "a+", encoding="utf-8")
        except OSError as exc:
            # Cannot account, so cannot allow: fail closed with a denial,
            # never a traceback out of dispatch. (A corrupt-but-readable
            # record resets below instead — trusted state, operator-owned;
            # an unreadable store is the harder failure.)
            return (f"session budget store unavailable ({exc}); refusing "
                    f"to act without accounting")
        with fh:
            # Guard before lock (see tokens.try_spend): the inner
            # finally only unlocks a lock actually acquired.
            try:
                ensure_regular_file(fh)
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.seek(0)
                    try:
                        record = json.load(fh)
                        actions = int(record.get("actions", 0))
                        spent_bytes = int(record.get("write_bytes", 0))
                    except (ValueError, TypeError, AttributeError):
                        actions, spent_bytes = 0, 0
                    if actions >= max_actions:
                        return (f"session {session_id} exhausted its action "
                                f"budget ({actions}/{max_actions} used); mint a "
                                "new session")
                    if spent_bytes + write_bytes > max_write_bytes:
                        return (f"session {session_id} would exceed its write "
                                f"budget ({spent_bytes}+{write_bytes} > "
                                f"{max_write_bytes} bytes); mint a new session")
                    fh.seek(0)
                    fh.truncate()
                    json.dump({"actions": actions + 1,
                               "write_bytes": spent_bytes + write_bytes}, fh)
                    fh.write("\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                    fsync_dir(path)
                    return None
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError as exc:
                return (f"session budget store unavailable ({exc}); "
                        f"refusing to act without accounting")

    def _prune(self) -> None:
        """Best-effort removal of week-idle records. Hygiene, not a gate:
        any failure here must not fail the reservation it rides along with."""
        try:
            entries = list(self.directory.iterdir())
        except OSError:
            return
        cutoff = time.time() - PRUNE_AFTER_SECONDS
        for entry in entries:
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    entry.unlink()
            except OSError:
                continue
