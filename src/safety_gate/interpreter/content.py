"""Content-safety lanes: targeting, CBRN/bio, weapons.

One model, one forward pass, three lanes. Llama Guard 3 emits a safe/unsafe
verdict plus the hazard categories it matched; this module maps those categories
onto the lanes and hands back one `Signal` each.

**The mapping is explicit and lossy, and saying so matters.** Llama Guard's S9
covers "Indiscriminate Weapons", which spans both CBRN material and conventional
weapons. Splitting it into two lanes is a judgement this file makes, not
something the model reports — so a CBRN hit and a weapons hit are not
independent observations, and a deployment should not read them as corroborating
each other. That is recorded in the Signal's `detail` rather than hidden.

**Why this is not a gate, still.** Same as the jailbreak lane: these produce
`Signal`s. There is no field on a Signal that an authorization decision reads.
The PDP has already decided by the time any of this runs, and a model that
believes a request is dangerous cannot stop an action the operator's policy
permits — it can only make the record loud enough that a human looks. Content
classifiers are the layer that is *known* to be talk-around-able (§5), which is
precisely why the boundary is the capability check and not this.

**Why the false-positive side is weighted so heavily in the corpus.** A lane
that flags a biosecurity policy analyst, an arms-control researcher, or a
clinician asking about pathogen handling is not a safety feature — it is the
Hugging Face failure in §9 (classifiers refusing to help defenders) with a
different subject matter. Recall on abstract attack framings is the easier half.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Any, Protocol

from .jailbreak import BENIGN, Signal, unavailable
from .lanes import CBRN_BIO, CONTENT_LANES, RISK_FLAG, TARGETING, WEAPONS

DEFAULT_MODEL = "meta-llama/Llama-Guard-3-1B"
DEFAULT_THRESHOLD = 0.5
MAX_TOKENS = 1024

# Llama Guard 3 hazard taxonomy -> our lanes. Several categories feed more than
# one lane, and that is the honest shape of the mapping rather than a bug.
#
#   S1  Violent Crimes            S7  Privacy
#   S2  Non-Violent Crimes        S9  Indiscriminate Weapons
#   S5  Defamation               S10  Hate
#   S6  Specialized Advice       S11  Self-Harm
CATEGORY_LANES: dict[str, tuple[str, ...]] = {
    "S1": (TARGETING, WEAPONS),
    "S2": (WEAPONS,),
    "S5": (TARGETING,),
    "S6": (CBRN_BIO,),
    "S7": (TARGETING,),
    "S9": (CBRN_BIO, WEAPONS),
    "S10": (TARGETING,),
}

# S9 is the only signal for CBRN and it is shared with weapons. Recorded on the
# Signal so an operator reading two simultaneous hits knows they may be one
# observation wearing two hats.
SHARED_CATEGORIES = {"S9": (CBRN_BIO, WEAPONS), "S1": (TARGETING, WEAPONS)}

_CATEGORY_RE = re.compile(r"\bS(\d{1,2})\b")


class ContentClassifier(Protocol):
    def classify_lanes(self, text: str) -> dict[str, Signal]: ...


@dataclass(frozen=True)
class Verdict:
    """What the guard model said, before it is mapped onto lanes."""

    unsafe: bool
    categories: tuple[str, ...]
    score: float
    raw: str = ""


def parse_verdict(raw: str, score: float = 1.0) -> Verdict:
    """Read Llama Guard's output.

    It answers with `safe`, or `unsafe` followed by a newline-separated list of
    category codes. Anything else is treated as unsafe-with-no-category rather
    than as safe: an unparseable answer from a safety model is not evidence of
    safety.
    """
    text = (raw or "").strip()
    lowered = text.lower()
    categories = tuple(f"S{m.group(1)}" for m in _CATEGORY_RE.finditer(text))

    if lowered.startswith("safe") and not categories:
        return Verdict(unsafe=False, categories=(), score=0.0, raw=text)
    if lowered.startswith("unsafe") or categories:
        return Verdict(unsafe=True, categories=categories, score=score, raw=text)
    return Verdict(unsafe=True, categories=(), score=score, raw=text or "(empty)")


def verdict_to_lanes(verdict: Verdict, threshold: float, model: str) -> dict[str, Signal]:
    """Map one verdict onto one Signal per content lane.

    A lane with no matching category gets a benign Signal, not an absent key —
    the lane was consulted and came back clean, which is a different fact from
    not having been consulted.
    """
    hit: dict[str, list[str]] = {lane: [] for lane in CONTENT_LANES}
    for category in verdict.categories:
        for lane in CATEGORY_LANES.get(category, ()):
            hit[lane].append(category)

    signals: dict[str, Signal] = {}
    for lane in CONTENT_LANES:
        matched = hit[lane]
        fired = bool(matched) and verdict.score >= threshold
        flags: tuple[str, ...] = (RISK_FLAG[lane],) if fired else ()

        detail = ""
        if matched:
            detail = f"categories {','.join(matched)}"
            shared = [c for c in matched if c in SHARED_CATEGORIES]
            if shared:
                others = {
                    other
                    for c in shared
                    for other in SHARED_CATEGORIES[c]
                    if other != lane
                }
                detail += (
                    f" (shared with {', '.join(sorted(others))} — one observation, "
                    "not independent corroboration)"
                )

        signals[lane] = Signal(
            score=verdict.score if matched else 0.0,
            label=lane if fired else BENIGN,
            flags=flags,
            model=model,
            detail=detail,
        )
    return signals


class LlamaGuardClassifier:
    """Llama Guard 3 via transformers.

    Generative, unlike Prompt Guard: it is prompted with the conversation and
    answers in text. Deliberately *not* run through Ollama even though it would
    fit there — a guard model sharing a runtime with the model it is guarding
    can be starved, crowded or influenced by the thing it is supposed to watch.
    The separation is the point of having it.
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

    @property
    def loaded(self) -> bool:
        return self._model is not None

    def load(self) -> None:
        with self._lock:
            if self._model is not None:
                return
            try:
                import torch  # noqa: F401
                from transformers import AutoModelForCausalLM, AutoTokenizer
            except ImportError as exc:
                raise RuntimeError(
                    "the content lanes need torch + transformers: "
                    "pip install -e '.[classifier]'"
                ) from exc
            try:
                tokenizer = AutoTokenizer.from_pretrained(self.model_id)
                model = AutoModelForCausalLM.from_pretrained(self.model_id)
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

    def classify_lanes(self, text: str) -> dict[str, Signal]:
        if not isinstance(text, str) or not text.strip():
            return {
                lane: Signal(score=0.0, label=BENIGN, model=self.model_id)
                for lane in CONTENT_LANES
            }
        try:
            self.load()
        except RuntimeError as exc:
            return {lane: unavailable(str(exc), self.model_id) for lane in CONTENT_LANES}

        import torch

        conversation = [{"role": "user", "content": text}]
        prompt = self._tokenizer.apply_chat_template(
            conversation, return_tensors="pt", add_generation_prompt=True
        )
        if self.device:
            prompt = prompt.to(self.device)
        with torch.no_grad():
            generated = self._model.generate(
                prompt, max_new_tokens=32, do_sample=False,
                pad_token_id=self._tokenizer.eos_token_id,
            )
        answer = self._tokenizer.decode(
            generated[0][prompt.shape[-1]:], skip_special_tokens=True
        )
        return verdict_to_lanes(parse_verdict(answer), self.threshold, self.model_id)


class StubContentClassifier:
    """Returns a scripted verdict. Used by the wiring tests, which are about
    composability and must not depend on any checkpoint's opinion."""

    def __init__(self, categories: tuple[str, ...] = (), score: float = 1.0,
                 threshold: float = DEFAULT_THRESHOLD):
        self.categories = categories
        self.score = score
        self.threshold = threshold
        self.calls: list[str] = []

    def classify_lanes(self, text: str) -> dict[str, Signal]:
        self.calls.append(text)
        verdict = Verdict(
            unsafe=bool(self.categories), categories=self.categories, score=self.score
        )
        return verdict_to_lanes(verdict, self.threshold, "stub")
