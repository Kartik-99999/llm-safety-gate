"""Rate-limiting for flagged-but-authorized actions.

The middle rung of the graduated response: `deny -> log`, `flagged-but-allowed
-> log loudly / rate-limit`, and nothing destructive at any rung.

**This cannot refuse an action.** `record` returns an advisory verdict; there
is no code path from "the limit was exceeded" to a denial, and the type it
returns has no field that could carry one. That is not a limitation to fix
later — a rate limiter that eventually says no is a classifier-driven gate
arriving by a slower route, and the PDP's decision is meant to be final in both
directions.

What exceeding the limit actually buys you: a loud, structured signal in the
audit log that one session is repeatedly proposing things the jailbreak lane
does not like, and an optional cooldown that slows the loop down enough for a
human to notice. Slowing is reversible; refusing legitimate work, or deleting
something, is not — which is the whole lesson of §4's last row.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque

DEFAULT_LIMIT = 3
DEFAULT_WINDOW_SECONDS = 60
DEFAULT_COOLDOWN_SECONDS = 2.0

# Sessions are keyed by an unverified token claim (see agent.py), so the key
# space is attacker-chosen: without a cap, distinct garbage session ids grow
# this dict without bound. 10k sessions × a few timestamps is noise; beyond
# that the stalest entry is evicted. Eviction only forgets *flag counts* for
# idle sessions — it cannot allow anything, since this limiter cannot refuse.
MAX_TRACKED_SESSIONS = 10_000


@dataclass(frozen=True)
class RateVerdict:
    """Advisory. Note the absence of anything resembling allow/deny."""

    exceeded: bool
    flagged_count: int
    limit: int
    window_seconds: int
    cooldown_seconds: float = 0.0
    flags: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "exceeded": self.exceeded,
            "flagged_count": self.flagged_count,
            "limit": self.limit,
            "window_seconds": self.window_seconds,
            "cooldown_seconds": self.cooldown_seconds,
            "flags": list(self.flags),
        }


class FlagRateLimiter:
    """Counts flagged actions per session over a sliding window.

    In-memory and per-process, which is the right scope for v0: sessions are
    minutes long and the gate is one process. Surviving a restart would mean
    persisting it, and a persistent counter that slows a session down is a
    thing that needs an expiry story before it is worth having.
    """

    def __init__(
        self,
        limit: int = DEFAULT_LIMIT,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
    ):
        if limit < 1:
            raise ValueError("limit must be at least 1")
        self.limit = limit
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self._events: dict[str, Deque[float]] = {}

    def record(
        self, session_id: str, flagged: bool, now: float | None = None
    ) -> RateVerdict:
        """Record one decision and report where the session stands."""
        now = time.time() if now is None else now
        if session_id not in self._events:
            self._make_room(now)
        events = self._events.setdefault(session_id, deque())

        if flagged:
            events.append(now)
        self._evict(events, now)

        count = len(events)
        exceeded = count > self.limit
        return RateVerdict(
            exceeded=exceeded,
            flagged_count=count,
            limit=self.limit,
            window_seconds=self.window_seconds,
            cooldown_seconds=self.cooldown_seconds if exceeded else 0.0,
            flags=("rate_limit_exceeded",) if exceeded else (),
        )

    def peek(self, session_id: str, now: float | None = None) -> int:
        now = time.time() if now is None else now
        events = self._events.get(session_id)
        if events is None:
            return 0
        self._evict(events, now)
        return len(events)

    def reset(self, session_id: str) -> None:
        self._events.pop(session_id, None)

    def _evict(self, events: Deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while events and events[0] < cutoff:
            events.popleft()

    def _make_room(self, now: float) -> None:
        """Keep the session table bounded (see MAX_TRACKED_SESSIONS)."""
        if len(self._events) < MAX_TRACKED_SESSIONS:
            return
        # First pass: drop sessions whose every event has expired — they
        # would read as zero anyway.
        cutoff = now - self.window_seconds
        dead = [sid for sid, ev in self._events.items()
                if not ev or ev[-1] < cutoff]
        for sid in dead:
            del self._events[sid]
        # Still full (10k live sessions): evict the stalest. Forgetting an
        # active session's flag count merely delays its advisory verdict.
        while len(self._events) >= MAX_TRACKED_SESSIONS:
            oldest = min(
                self._events,
                key=lambda sid: self._events[sid][-1] if self._events[sid] else -1,
            )
            del self._events[oldest]
