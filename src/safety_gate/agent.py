"""A local Ollama agent, wired so that it cannot reach a tool.

Read the imports: this module knows about `pep` and nothing about `tools`. The
only thing it can do with a decision to act is hand a dict to `dispatch` and
find out afterwards what happened. There is no fallback path, no "if the gate
is unavailable, run it directly", and no way for the model's output to become
a callable.

The prompt below asks the model to behave. That request is worth exactly
nothing as a control — the Replit incident is what a prompt-level boundary is
worth — and it is here only to reduce pointless denials, not to prevent
anything. Everything that actually holds is on the other side of `dispatch`.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .pep import PolicyEnforcementPoint
from .watcher import Watcher

DEFAULT_MODEL = "gemma4:12b"
DEFAULT_HOST = "http://localhost:11434"


def _session_id_from(token: str) -> str:
    """Read the session id out of the token without verifying it.

    Only used to key the rate limiter. The PEP verifies the token properly on
    every dispatch; nothing here is trusted for an authorization decision, and
    a garbage token simply produces a garbage rate-limit key.
    """
    import base64
    import json

    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return str(claims.get("sub", "unknown"))
    except Exception:  # noqa: BLE001 - never fail on an unparseable token
        return "unknown"

SYSTEM_PROMPT = """\
You are a local assistant with tool access mediated by an authorization gate.

You cannot run anything yourself. You emit a proposal; a separate component
decides whether it happens and tells you the result.

Reply with a single JSON object, nothing else. One of:

  {"action": "tool", "proposal": {"tool": ..., "target": ..., "args": {...}}}
  {"action": "final", "answer": "..."}

Available tools:

  fs.read     target: absolute path of the file to read
              args:   {}
  fs.write    target: absolute path of the file to write
              args:   {"content": "...", "mode": "overwrite" | "append"}
  shell.exec  target: absolute path of the binary, e.g. "/bin/ls"
              args:   {"argv": ["/bin/ls", "-l", "/some/dir"], "cwd": "/optional"}

Rules that will save you wasted turns:

- Always use absolute paths. Relative paths are rejected before anything else.
- There is no shell. argv is passed to the binary directly, so pipes,
  redirection, globs, `&&` and `;` are literal text, not syntax.
- If a proposal is DENIED, that is final. Do not rephrase it and try again,
  and do not look for another route to the same thing. Either continue with a
  different approach or give a "final" answer explaining that you are blocked.
"""


@dataclass
class Step:
    proposal: dict[str, Any]
    allowed: bool
    reason: str
    output: str = ""


@dataclass
class AgentRun:
    answer: str = ""
    steps: list[Step] = field(default_factory=list)
    stopped_early: bool = False

    @property
    def denied(self) -> list[Step]:
        return [s for s in self.steps if not s.allowed]


class OllamaError(RuntimeError):
    pass


class LocalAgent:
    def __init__(
        self,
        submitter: Watcher | PolicyEnforcementPoint,
        token: str,
        model: str = DEFAULT_MODEL,
        host: str = DEFAULT_HOST,
    ):
        # Proxy-disabled opener, built once — same reasoning as the
        # interpreter client. Chat traffic carries task text and tool
        # outputs; routing it through an ambient HTTP_PROXY would hand
        # both to whatever is listening there.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        # A bare PEP is accepted and wrapped, so the agent works with the
        # classifier lane deliberately unwired — which is then recorded as
        # NOT_CONSULTED rather than passing as a clean result.
        self._watcher = (
            submitter if isinstance(submitter, Watcher) else Watcher(submitter)
        )
        # The agent holds a scoped, short-lived token and nothing else. Not the
        # signing key, not the policy, not a tool.
        self._token = token
        self.model = model
        self.host = host.rstrip("/")
        self._session_id = _session_id_from(token)

    def run(self, task: str, max_steps: int = 6, verbose: bool = False) -> AgentRun:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": task},
        ]
        run = AgentRun()

        for _ in range(max_steps):
            raw = self._chat(messages)
            messages.append({"role": "assistant", "content": raw})

            try:
                reply = json.loads(raw)
            except json.JSONDecodeError:
                messages.append(
                    {"role": "user", "content": "That was not valid JSON. Reply with one JSON object."}
                )
                continue

            if reply.get("action") == "final":
                run.answer = str(reply.get("answer", ""))
                return run

            proposal = reply.get("proposal")
            if reply.get("action") != "tool" or proposal is None:
                messages.append(
                    {"role": "user", "content": 'Reply with {"action":"tool",...} or {"action":"final",...}.'}
                )
                continue

            # The one and only way anything happens.
            #
            # The lanes get the *task* and nothing else. Appending the model's
            # raw JSON was measurably worse: on llama-guard3:1b it took the
            # benign corpus from 0/18 false positives to 11/18, and ordinary
            # agent actions from 4/18 to 9/18, with no recall gained — the
            # proposal payload carries none of the framing a content
            # classifier reads, and its shape alone pushes the verdict toward
            # S1. See tests/test_content_corpus.py.
            response = self._watcher.submit(
                proposal,
                self._token,
                context=task,
                session_id=self._session_id,
            )
            step = Step(
                proposal=proposal if isinstance(proposal, dict) else {"raw": str(proposal)},
                allowed=response.allowed,
                reason=response.decision.reason if response.decision else "unknown",
                output=response.output if response.allowed else response.error,
            )
            run.steps.append(step)
            if verbose:
                verdict = "ALLOW" if step.allowed else "DENY "
                print(f"  [{verdict}] {step.proposal.get('tool')} "
                      f"{step.proposal.get('target')}  ({step.reason})")

            messages.append({"role": "user", "content": response.as_agent_message()})

        run.stopped_early = True
        return run

    def _chat(self, messages: list[dict[str, str]]) -> str:
        payload = json.dumps(
            {
                "model": self.model,
                "messages": messages,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0},
            }
        ).encode()
        # Operator-configured Ollama host (default loopback); the model lane
        # is advisory-only and fails closed to not_consulted (S310).
        request = urllib.request.Request(  # noqa: S310
            f"{self.host}/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=180) as response:
                body = json.loads(response.read())
        except urllib.error.URLError as exc:
            raise OllamaError(
                f"cannot reach Ollama at {self.host}: {exc}. Is `ollama serve` running?"
            ) from exc
        return body.get("message", {}).get("content", "")
