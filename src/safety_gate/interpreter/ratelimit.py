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
