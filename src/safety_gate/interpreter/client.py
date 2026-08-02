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
import urllib.error
import urllib.request

from .jailbreak import BENIGN, JAILBREAK, Signal, unavailable

DEFAULT_ENDPOINT = "http://127.0.0.1:8129"
DEFAULT_TIMEOUT = 2.0


class InterpreterClient:
    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.timeout = timeout

    def health(self) -> dict:
        try:
            with urllib.request.urlopen(
                f"{self.endpoint}/health", timeout=self.timeout
            ) as response:
                return json.loads(response.read())
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def classify(self, text: str) -> Signal:
        if not isinstance(text, str) or not text.strip():
            return Signal(score=0.0, label=BENIGN, model="none")

        request = urllib.request.Request(
            f"{self.endpoint}/classify",
            data=json.dumps({"text": text}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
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

        return Signal(
            score=score,
            label=label,
            flags=tuple(body.get("flags", ())),
            model=str(body.get("model", "")),
            truncated=bool(body.get("truncated", False)),
        )
