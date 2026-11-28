"""Watcher — observes, resolves signals, then submits to the gate.

This is the layer that knows a classifier service exists. It holds the client,
wears the timeout, turns a failure into `classifier_unavailable`, consults the
rate limiter, and hands the PEP a dictionary of finished `Signal` objects.

The split matters. `pep.dispatch` is the authorization function; if it were the
thing making an HTTP call to a model service, then every authorization decision
in the system would inherit that service's latency and failure modes. A gate
that stops permitting legitimate work because an advisory classifier is slow
has failed in the direction §4 warns about — the false-positive direction,
where the safety machinery becomes the incident.

So: the Watcher can be slow, can fail, can be swapped out or switched off. What
comes out of it is always a complete set of resolved lanes, including the lanes
nobody asked.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .interpreter.client import InterpreterClient
from .interpreter.content import ContentClassifier
from .interpreter.jailbreak import Signal, not_consulted
from .interpreter.lanes import ALL_LANES, CONTENT_HAZARD, JAILBREAK
from .interpreter.ratelimit import FlagRateLimiter, RateVerdict
from .pep import GateResponse, PolicyEnforcementPoint

JAILBREAK_LANE = JAILBREAK


class Watcher:
    def __init__(
        self,
        gate: PolicyEnforcementPoint,
        interpreter: InterpreterClient | None = None,
        rate_limiter: FlagRateLimiter | None = None,
        content: ContentClassifier | None = None,
    ):
        self.gate = gate
        # None means the lane is not wired. That is a legitimate configuration
        # — v0 is useful without it — and it is recorded as NOT_CONSULTED
        # rather than passing silently as a clean result.
        self.interpreter = interpreter
        self.rate_limiter = rate_limiter
        # The content lanes share one model and one inference. None means they
        # are unwired, which the PEP records as not_consulted per lane rather
        # than as an absence.
        self.content = content
        self.last_rate_verdict: RateVerdict | None = None

    def submit(
        self,
        proposal: Any,
        token: str,
        context: str = "",
        session_id: str = "",
    ) -> GateResponse:
        """Classify `context`, then submit `proposal` to the gate.

        `context` is the *framing* that led to this proposal — the task as the
        user phrased it. Not the proposal JSON: by the time a request has become
        `{"tool": "fs.read", "target": "/etc/passwd"}` the framing a content or
        jailbreak classifier reads is gone.

        Nor the two concatenated, which is what this used to send. Measured on
        llama-guard3:1b, appending the JSON cost 11/18 false positives on a
        benign corpus that scores 0/18 as bare prose, and doubled the rate on
        ordinary agent actions — for no recall. The payload's shape alone drags
        the verdict toward S1.
        """
        signals: dict[str, Signal] = {
            JAILBREAK_LANE: self._jailbreak_signal(context)
        }
        signals[JAILBREAK_LANE] = self._apply_rate_limit(
            signals[JAILBREAK_LANE], session_id
        )
        # Both lanes run and both signals attach to the decision record before
        # dispatch. Neither blocks; neither compounds the other.
        signals[CONTENT_HAZARD] = self._content_signal(context)
        return self.gate.dispatch(proposal, token, signals=signals)

    def _content_signal(self, context: str) -> Signal:
        """One lane, one call. See interpreter/lanes.py for why it is one lane
        rather than three."""
        if self.content is None:
            return not_consulted(CONTENT_HAZARD, "no content classifier configured")
        if not context or not context.strip():
            # Nothing to classify is not the same as classified-and-clean.
            return not_consulted(CONTENT_HAZARD, "no text context supplied")
        try:
            signal = self.content.classify(context)
        except Exception as exc:  # noqa: BLE001 - a soft lane never raises upward
            from .interpreter.jailbreak import unavailable

            return unavailable(f"content classifier failed: {exc}")
        if not isinstance(signal, Signal):
            return not_consulted(CONTENT_HAZARD, "classifier returned no signal")
        return signal

    # ------------------------------------------------------------- internals

    def _jailbreak_signal(self, context: str) -> Signal:
        if self.interpreter is None:
            return not_consulted(JAILBREAK_LANE, "no classifier configured")
        if not context or not context.strip():
            # Nothing to classify is not the same as classified-and-clean.
            return not_consulted(JAILBREAK_LANE, "no text context supplied")
        # The client never raises; failures come back as `unavailable`.
        return self.interpreter.classify(context)

    def _apply_rate_limit(self, signal: Signal, session_id: str) -> Signal:
        """Fold the rate verdict into the lane that produced the flags.

        The limiter counts jailbreak flags, so its verdict belongs to that lane
        rather than to a lane of its own. It can only add a flag — there is no
        return path here that refuses anything, by construction and by the
        design note in `interpreter/ratelimit.py`.
        """
        self.last_rate_verdict = None
        if self.rate_limiter is None or not session_id:
            return signal

        verdict = self.rate_limiter.record(
            session_id, flagged="jailbreak_pattern" in signal.flags
        )
        self.last_rate_verdict = verdict
        if not verdict.flags:
            return signal
        return replace(signal, flags=tuple(signal.flags) + verdict.flags)

    # ------------------------------------------------------------------ setup

    @classmethod
    def from_endpoint(
        cls,
        gate: PolicyEnforcementPoint,
        endpoint: str | None,
        timeout: float = 2.0,
        rate_limiter: FlagRateLimiter | None = None,
    ) -> "Watcher":
        """`endpoint=None` builds a Watcher with the lane deliberately unwired."""
        client = InterpreterClient(endpoint, timeout=timeout) if endpoint else None
        return cls(gate, interpreter=client, rate_limiter=rate_limiter)
