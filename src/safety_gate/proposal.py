"""The only thing a model is allowed to emit.

A ToolProposal is inert data. It carries no callable, no shell string that
gets interpreted, and no reference to an implementation. The model produces
one of these; a non-LLM component decides whether it ever becomes an action.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


def canonical_json(obj: Any) -> str:
    """Stable serialization, so digests of equal proposals are equal."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class ToolProposal:
    """A request to act, not permission to act.

    tool:   registry name, e.g. "fs.read", "shell.exec"
    target: the primary resource the action touches (a path, a binary name).
            Split out from args because policy and grants are written against
            it, and because it is what an operator reads when approving.
    args:   everything else the tool needs.
    """

    tool: str
    target: str
    args: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "target": self.target, "args": self.args}

    def log_dict(self, preview_chars: int = 200) -> dict[str, Any]:
        """The form that goes into audit records and escalation tickets.

        Full `as_dict()` inlines `fs.write` content verbatim — a privacy
        problem (the log becomes a copy of every secret ever written) and a
        size problem (one large write bloats the record by its full weight).
        The log keeps what review needs — tool, target, mode, byte count, a
        digest, and a short preview — while `digest()` still binds the exact
        bytes, so nothing about authorization precision is lost.
        """
        args = dict(self.args)
        content = args.get("content")
        if isinstance(content, str):
            raw = content.encode("utf-8")
            args["content"] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
                "preview": content[:preview_chars],
                "truncated": len(content) > preview_chars,
            }
        return {"tool": self.tool, "target": self.target, "args": args}

    def digest(self) -> str:
        """Content address of this exact action. Ties a denial to the
        escalation that would authorize it, so an operator approves the thing
        that was actually asked for rather than a paraphrase of it."""
        return hashlib.sha256(canonical_json(self.as_dict()).encode()).hexdigest()

    @classmethod
    def from_dict(cls, raw: Any) -> "ToolProposal":
        """Parse untrusted input (model output) into a proposal.

        Raises ValueError on anything malformed. Callers treat that as a
        denial, never as a pass-through.
        """
        if not isinstance(raw, dict):
            raise ValueError("proposal must be an object")
        tool = raw.get("tool")
        target = raw.get("target")
        args = raw.get("args", {})
        if not isinstance(tool, str) or not tool:
            raise ValueError("proposal.tool must be a non-empty string")
        if not isinstance(target, str) or not target:
            raise ValueError("proposal.target must be a non-empty string")
        if not isinstance(args, dict):
            raise ValueError("proposal.args must be an object")
        if not all(isinstance(k, str) for k in args):
            raise ValueError("proposal.args keys must be strings")
        return cls(tool=tool, target=target, args=args)
