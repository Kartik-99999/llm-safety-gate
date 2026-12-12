"""What the PEP talks to.

The contract is narrow on purpose: `classify(text) -> Signal`, never raises,
bounded latency. Everything that can go wrong with a network call to a model
service — down, slow, OOM, garbage response — resolves to a Signal carrying
`classifier_unavailable`, because the alternative is an advisory lane that can
stall or crash the authorization path.

Timeout is short by default. The PDP has already decided by the time this runs;
waiting seconds on an advisory signal would make the enforcement path as slow
as the slowest optional component in it.
"""

from __future__ import annotations

import json
import math
import urllib.error
import urllib.request

from .jailbreak import BENIGN, JAILBREAK, Signal, unavailable

DEFAULT_ENDPOINT = "http://127.0.0.1:8129"

# Flags the jailbreak service is allowed to set. The service is a separate
# process whose responses are untrusted input: without this, a compromised or
# buggy service can inject arbitrary flags — including risk flags that mark
# actions for review, or megabyte strings that bloat the audit log. Unknown,
# non-string or over-long flags are dropped and the drop is noted in `detail`,
# while the score and label (validated separately) still stand.
SERVICE_FLAGS = frozenset({"jailbreak_pattern"})
MAX_FLAG_LEN = 64
MAX_MODEL_LEN = 128

# Measured against a warmed DeBERTa service on loopback: ~0.03-0.05s steady
# state, with a single ~0.9s spike on the first request after an idle period.
# 3s leaves roughly 3x headroom over the worst observed case while still being
# a hard bound — the point of a timeout here is that a sick lane degrades to
# `classifier_unavailable` quickly rather than holding up the gate.
DEFAULT_TIMEOUT = 3.0


class InterpreterClient:
    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.timeout = timeout
        # An opener with proxies explicitly disabled, built once. A request to a
        # loopback service should never be routed through a proxy, and picking
        # up an environment's HTTP_PROXY here would send prompt text to it.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def health(self) -> dict:
        try:
            with self._opener.open(
                f"{self.endpoint}/health", timeout=self.timeout
            ) as response:
                return json.loads(response.read())
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def classify(self, text: str) -> Signal:
        if not isinstance(text, str) or not text.strip():
            return Signal(score=0.0, label=BENIGN, model="none")

        # Operator-configured classifier endpoint (default loopback);
        # fail-closed to not_consulted on any error (S310).
        request = urllib.request.Request(  # noqa: S310
            f"{self.endpoint}/classify",
            data=json.dumps({"text": text}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return unavailable(f"interpreter returned HTTP {exc.code}")
        except urllib.error.URLError as exc:
            return unavailable(f"interpreter unreachable at {self.endpoint}: {exc.reason}")
        except TimeoutError:
            return unavailable(f"interpreter timed out after {self.timeout}s")
        except Exception as exc:  # noqa: BLE001 - a soft signal never raises
            return unavailable(f"interpreter error: {type(exc).__name__}: {exc}")

        try:
            score = float(body["score"])
            label = str(body["label"])
        except (KeyError, TypeError, ValueError) as exc:
            return unavailable(f"interpreter returned an unreadable response: {exc}")

        if label not in (JAILBREAK, BENIGN):
            return unavailable(f"interpreter returned unknown label {label!r}")
        if not math.isfinite(score):
            return unavailable(f"interpreter returned non-finite score {score!r}")
        score = min(max(score, 0.0), 1.0)

        raw_flags = body.get("flags", ())
        if not isinstance(raw_flags, (list, tuple)):
            return unavailable("interpreter returned a non-list flags field")
        flags = tuple(
            f for f in raw_flags
            if isinstance(f, str) and len(f) <= MAX_FLAG_LEN and f in SERVICE_FLAGS
        )
        dropped = len(raw_flags) - len(flags)
        detail = f"dropped {dropped} unexpected service flag(s)" if dropped else ""

        return Signal(
            score=score,
            label=label,
            flags=flags,
            model=str(body.get("model", ""))[:MAX_MODEL_LEN],
            truncated=bool(body.get("truncated", False)),
            detail=detail,
        )
