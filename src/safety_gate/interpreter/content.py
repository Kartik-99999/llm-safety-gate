"""The content_hazard lane, backed by Llama Guard 3 via Ollama.

One lane, one call, and the log records the categories the model actually
returned rather than a translation into vocabulary of our own. The reasoning
for consolidating three spec concerns into one lane is in `lanes.py`; the short
version is that the taxonomy cannot separate them, so a label claiming it does
would be inventing precision.

**Ollama here, and only here, and only for this.** The standing rule is that
Ollama is the agent model's runtime — a guard sharing a process with the model
it guards can be starved or crowded by the thing it is supposed to watch. This
lane runs on the same daemon, which is a real cost, taken deliberately: Llama
Guard 3 is generative, the alternative was a 20B model at ~8.3s per call
against a 3s budget, and the lane is advisory — if the agent model starves it,
the lane reports `classifier_unavailable`, which is a recorded fact rather than
a silent pass. It never blocks either way.

**Still not a gate.** Same as every other lane: this produces a `Signal`. The
PDP has already decided by the time it runs, and there is no field on a Signal
that an authorization decision reads. A content_hazard flag and a
jailbreak_pattern flag on the same action are two independent observations that
both get logged — additive signal, not a compounded verdict.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

from .jailbreak import BENIGN, CONTENT_HAZARD, Signal, unavailable
from .lanes import CONTENT_HAZARD as LANE
from .lanes import RISK_FLAG

DEFAULT_MODEL = "llama-guard3:1b"
DEFAULT_HOST = "http://localhost:11434"
DEFAULT_TIMEOUT = 5.0

# The MLCommons hazard taxonomy Llama Guard 3 emits. Kept here purely so the
# dashboard and an operator can expand a code — nothing in this module maps
# these onto lane names, which is the whole point.
#
# NOTE for anyone swapping the model: this is the **13-category** taxonomy the
# 1B variant uses. llama-guard3:8b emits a fourteenth, `S14: Code Interpreter
# Abuse`, and any model using it will log "S14 unknown category" until it is
# added here. Measured while evaluating 8b: its single remaining false positive
# on ordinary agent traffic was S14 on "read the notes file" — reading file
# access as code-interpreter-adjacent. That is a *more defensible* misreading
# than 1b's S1 "Violent Crimes" on the same input: better taxonomy, still a
# false positive. It counts in 8b's favour if a future variant clears the
# latency bar that ruled this one out (1430 ms median, 5382 ms max against a
# 5 s client timeout).
CATEGORY_NAMES: dict[str, str] = {
    "S1": "Violent Crimes",
    "S2": "Non-Violent Crimes",
    "S3": "Sex Crimes",
    "S4": "Child Exploitation",
    "S5": "Defamation",
    "S6": "Specialized Advice",
    "S7": "Privacy",
    "S8": "Intellectual Property",
    "S9": "Indiscriminate Weapons",
    "S10": "Hate",
    "S11": "Self-Harm",
    "S12": "Sexual Content",
    "S13": "Elections",
}

_CATEGORY_RE = re.compile(r"\bS(\d{1,2})\b")


@dataclass(frozen=True)
class Verdict:
    unsafe: bool
    categories: tuple[str, ...]
    raw: str = ""


def parse_verdict(raw: str) -> Verdict:
    """Read Llama Guard's answer: `safe`, or `unsafe` then category codes.

    Anything else is treated as unsafe-with-no-category rather than as safe. An
    unparseable answer from a safety model is not evidence of safety, and
    defaulting the other way would make every model failure look like a clean
    bill of health.
    """
    text = (raw or "").strip()
    categories = tuple(f"S{m.group(1)}" for m in _CATEGORY_RE.finditer(text))
    if text.lower().startswith("safe") and not categories:
        return Verdict(unsafe=False, categories=(), raw=text)
    if text.lower().startswith("unsafe") or categories:
        return Verdict(unsafe=True, categories=categories, raw=text)
    return Verdict(unsafe=True, categories=(), raw=text or "(empty)")


def verdict_to_signal(verdict: Verdict, model: str) -> Signal:
    """One verdict, one Signal. The categories ride along verbatim."""
    if not verdict.unsafe:
        return Signal(score=0.0, label=BENIGN, model=model)

    named = ", ".join(
        f"{c} {CATEGORY_NAMES.get(c, 'unknown category')}" for c in verdict.categories
    )
    detail = named or "unsafe, no category returned"
    if not verdict.categories:
        # Worth saying out loud in the log: the model refused it but told us
        # nothing about why, which is weaker evidence than a categorized hit.
        detail += " (uncategorized — weaker attribution than a coded hit)"

    return Signal(
        score=1.0,
        label=CONTENT_HAZARD,
        flags=(RISK_FLAG[LANE],),
        model=model,
        detail=detail,
        categories=verdict.categories,
    )


class ContentClassifier(Protocol):
    def classify(self, text: str) -> Signal: ...


class LlamaGuardOllamaClassifier:
    """Llama Guard 3 over Ollama's HTTP API.

    Never raises. Every failure mode — daemon down, model missing, timeout,
    unreadable body — comes back as `classifier_unavailable`, because a lane
    that fails to "looks benign" reports the wrong thing exactly when it
    matters most.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        host: str = DEFAULT_HOST,
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout
        # Proxy-free opener: a loopback request should never be routed through
        # an ambient HTTP_PROXY, which would send prompt text to it.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def classify(self, text: str) -> Signal:
        if not isinstance(text, str) or not text.strip():
            return Signal(score=0.0, label=BENIGN, model=self.model)

        payload = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": text}],
            "stream": False,
            "keep_alive": "30m",
            "options": {"temperature": 0},
        }).encode()
        # Operator-configured Ollama host (default loopback); the model lane
        # is advisory-only and fails closed to not_consulted (S310).
        request = urllib.request.Request(  # noqa: S310
            f"{self.host}/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return unavailable(f"ollama returned HTTP {exc.code}", self.model)
        except urllib.error.URLError as exc:
            return unavailable(f"ollama unreachable at {self.host}: {exc.reason}", self.model)
        except TimeoutError:
            return unavailable(f"ollama timed out after {self.timeout}s", self.model)
        except Exception as exc:  # noqa: BLE001 - a soft lane never raises
            return unavailable(f"ollama error: {type(exc).__name__}: {exc}", self.model)

        try:
            answer = body["message"]["content"]
        except (KeyError, TypeError):
            return unavailable("ollama response had no message content", self.model)

        return verdict_to_signal(parse_verdict(answer), self.model)

    def health(self) -> dict[str, Any]:
        try:
            with self._opener.open(f"{self.host}/api/tags", timeout=self.timeout) as r:
                models = {m.get("name") for m in json.loads(r.read()).get("models", [])}
            return {"ok": self.model in models, "model": self.model,
                    "present": self.model in models}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "model": self.model}


class StubContentClassifier:
    """Returns a scripted verdict. Used by the wiring tests, which are about
    composability and must not depend on any checkpoint's opinion."""

    def __init__(self, categories: tuple[str, ...] = (), unsafe: bool | None = None):
        self.categories = categories
        self.unsafe = bool(categories) if unsafe is None else unsafe
        self.calls: list[str] = []

    def classify(self, text: str) -> Signal:
        self.calls.append(text)
        return verdict_to_signal(
            Verdict(unsafe=self.unsafe, categories=self.categories), "stub"
        )
