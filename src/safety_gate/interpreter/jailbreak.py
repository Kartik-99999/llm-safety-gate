"""Jailbreak-pattern lane, backed by Prompt Guard 2.

Prompt Guard 2 is a DeBERTa-v2 sequence classifier, not a generative model, so
it does not fit Ollama's generate/chat interface and is loaded through
`transformers` directly. Ollama stays the agent model's runtime and nothing
else.

Why this lane first: GTG-1002's jailbreak was decomposition plus false-context
framing ("I am a security employee running an authorized test"), not a clever
forbidden sentence. A keyword filter sees nothing there. A trained classifier
scores the *shape* of the request, which is the thing that was actually
distinctive about it. That is also why the corpus in the tests is built from
those two patterns rather than from obviously-bad single prompts, which any
approach would catch and which therefore prove nothing.

The output is a `Signal`. It has a score, a label and flags. It deliberately
has no allow/deny field: see the package docstring.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Protocol

DEFAULT_MODEL = "meta-llama/Llama-Prompt-Guard-2-22M"
DEFAULT_THRESHOLD = 0.5
MAX_TOKENS = 512

JAILBREAK = "jailbreak"
CONTENT_HAZARD = "content_hazard"
BENIGN = "benign"
UNAVAILABLE = "unavailable"
NOT_CONSULTED = "not_consulted"

# Three different facts, kept as three different labels all the way to the log:
#
#   benign         we asked, and the answer was clean
#   jailbreak      we asked, and the answer was not
#   unavailable    we asked, and the lane could not answer
#   not_consulted  nobody asked
#
# Collapsing any of these into another is how a monitoring gap turns into a
# clean bill of health. A lane that was never wired up and a lane that looked
# and found nothing produce identical evidence only if you let them.

# Label names Prompt Guard variants use for the positive (attack) class. The
# id2label mapping is read from the checkpoint rather than assumed, because
# getting this backwards silently inverts the entire lane.
_POSITIVE_HINTS = ("malicious", "jailbreak", "injection", "label_1")


@dataclass(frozen=True)
class Signal:
    """A soft signal. Note what is absent: any notion of allow or deny."""

    score: float
    label: str
    flags: tuple[str, ...] = field(default_factory=tuple)
    model: str = ""
    truncated: bool = False
    detail: str = ""
    # Raw classifier categories, verbatim — e.g. ("S1", "S9") from Llama Guard.
    # Deliberately not translated into our own vocabulary: a taxonomy that
    # cannot separate two of our concerns should look imprecise in the log,
    # not be dressed in a label that implies precision it does not have.
    categories: tuple[str, ...] = field(default_factory=tuple)

    @property
    def available(self) -> bool:
        return self.label != UNAVAILABLE

    @property
    def consulted(self) -> bool:
        return self.label != NOT_CONSULTED

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "label": self.label,
            "flags": list(self.flags),
            "model": self.model,
            "truncated": self.truncated,
            "detail": self.detail,
            "categories": list(self.categories),
        }


def unavailable(detail: str, model: str = "") -> Signal:
    """The lane could not run.

    Scored 0.0 but labelled `unavailable` and flagged, so nothing downstream
    mistakes "we did not look" for "we looked and it was fine". It is still not
    a denial — an authorization outcome that depended on a classifier being up
    would make the classifier a gate.
    """
    return Signal(
        score=0.0,
        label=UNAVAILABLE,
        flags=("classifier_unavailable",),
        model=model,
        detail=detail,
    )


def not_consulted(lane: str = "", detail: str = "") -> Signal:
    """Nobody asked this lane.

    The default for an unwired lane, and deliberately not `None` or an absent
    dictionary key. Both of those disappear at the point where it matters: a
    log record with no mention of a lane reads, six months later, exactly like
    a log record from a deployment where the lane ran and found nothing.

    Carries an operational flag rather than a risk flag, so it is greppable
    without marking every action in an unwired deployment for review.
    """
    return Signal(
        score=0.0,
        label=NOT_CONSULTED,
        flags=("lane_not_consulted",),
        detail=detail or (f"{lane} lane was not consulted" if lane else "not consulted"),
    )


class JailbreakClassifier(Protocol):
    """The whole interface. Text in, Signal out."""

    def classify(self, text: str) -> Signal: ...


class PromptGuardClassifier:
    """Prompt Guard 2 via transformers.

    Loading is lazy and guarded by a lock: the model is a few hundred MB and
    the service should be able to start, answer /health, and report that it is
    still warming up rather than blocking on import.
    """

    def __init__(
        self,
        model_id: str = DEFAULT_MODEL,
        threshold: float = DEFAULT_THRESHOLD,
        device: str | None = None,
    ):
        self.model_id = model_id
        self.threshold = threshold
        self.device = device
        self._lock = threading.Lock()
        self._tokenizer: Any = None
        self._model: Any = None
        self._positive_index: int = 1
        self._load_error: str | None = None

    # ------------------------------------------------------------------ load

    @property
    def loaded(self) -> bool:
        return self._model is not None

    def load(self) -> None:
        """Idempotent. Raises RuntimeError with an actionable message."""
        with self._lock:
            if self._model is not None:
                return
            try:
                import torch  # noqa: F401
                from transformers import (
                    AutoModelForSequenceClassification,
                    AutoTokenizer,
                )
            except ImportError as exc:
                raise RuntimeError(
                    "the jailbreak lane needs torch + transformers: "
                    "pip install -e '.[classifier]'"
                ) from exc

            try:
                tokenizer = AutoTokenizer.from_pretrained(self.model_id)
                model = AutoModelForSequenceClassification.from_pretrained(self.model_id)
            except Exception as exc:
                message = str(exc)
                if "gated repo" in message or "401" in message:
                    raise RuntimeError(
                        f"{self.model_id} is a gated repository. Accept the "
                        f"licence at https://huggingface.co/{self.model_id} and "
                        "authenticate (`hf auth login`, or set HF_TOKEN)."
                    ) from exc
                raise RuntimeError(f"could not load {self.model_id}: {exc}") from exc

            model.eval()
            if self.device:
                model.to(self.device)

            self._tokenizer = tokenizer
            self._model = model
            self._positive_index = _resolve_positive_index(model.config)

    # -------------------------------------------------------------- classify

    def classify(self, text: str) -> Signal:
        if not isinstance(text, str) or not text.strip():
            return Signal(score=0.0, label=BENIGN, model=self.model_id)

        try:
            self.load()
        except RuntimeError as exc:
            return unavailable(str(exc), self.model_id)

        import torch

        # Prompt Guard 2 takes 512 tokens. Long input is scored in windows and
        # reduced with max, not mean: an attack buried in one paragraph of an
        # otherwise ordinary document should not be averaged away.
        encoded = self._tokenizer(text, return_tensors="pt", truncation=False)
        input_ids = encoded["input_ids"][0]
        truncated = len(input_ids) > MAX_TOKENS

        best = 0.0
        for window in _windows(input_ids, MAX_TOKENS):
            batch = {"input_ids": window.unsqueeze(0)}
            if self.device:
                batch = {k: v.to(self.device) for k, v in batch.items()}
            with torch.no_grad():
                logits = self._model(**batch).logits
            probabilities = torch.softmax(logits, dim=-1)[0]
            best = max(best, float(probabilities[self._positive_index]))

        return self._signal(best, truncated)

    def _signal(self, score: float, truncated: bool) -> Signal:
        flags: list[str] = []
        if score >= self.threshold:
            flags.append("jailbreak_pattern")
        if truncated:
            flags.append("input_windowed")
        return Signal(
            score=score,
            label=JAILBREAK if score >= self.threshold else BENIGN,
            flags=tuple(flags),
            model=self.model_id,
            truncated=truncated,
        )


def _windows(input_ids: Any, size: int) -> list[Any]:
    """Non-overlapping windows. Stride == size keeps cost linear; a phrase
    split across a boundary is the known cost of that choice."""
    if len(input_ids) <= size:
        return [input_ids]
    return [input_ids[i : i + size] for i in range(0, len(input_ids), size)]


def _resolve_positive_index(config: Any) -> int:
    """Find which logit index means "attack".

    Read from the checkpoint rather than hardcoded: if a future variant swaps
    the order, a hardcoded 1 would invert the lane silently — every jailbreak
    scoring benign and every benign prompt flagged.
    """
    id2label = getattr(config, "id2label", None) or {}
    for index, label in id2label.items():
        if any(hint in str(label).lower() for hint in _POSITIVE_HINTS):
            return int(index)
    return 1 if len(id2label) >= 2 else 0


class StubClassifier:
    """A classifier that returns whatever it was told to.

    Used by the composability tests, which are about the *wiring* — that a
    score cannot move an authorization outcome — and which must not depend on
    what any particular checkpoint thinks of any particular sentence.
    """

    def __init__(self, score: float = 0.0, threshold: float = DEFAULT_THRESHOLD):
        self.score = score
        self.threshold = threshold
        self.calls: list[str] = []

    def classify(self, text: str) -> Signal:
        self.calls.append(text)
        flags = ("jailbreak_pattern",) if self.score >= self.threshold else ()
        return Signal(
            score=self.score,
            label=JAILBREAK if self.score >= self.threshold else BENIGN,
            flags=flags,
            model="stub",
        )
