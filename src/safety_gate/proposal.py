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
    # G04: sha256 of the executable bytes the gate authorized, set by
    # normalization for shell.exec (None for every other tool). The exec path
    # re-hashes at use and refuses on mismatch, so a binary swapped between
    # authorization and execution fails closed instead of running. Part of the
    # digest, so an operator approval binds the approved bytes, not just the
    # path. Never accepted from untrusted input (see from_dict).
    exec_digest: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "target": self.target, "args": self.args,
                "exec_digest": self.exec_digest}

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
        out: dict[str, Any] = {"tool": self.tool, "target": self.target,
                                 "args": args}
        if self.exec_digest is not None:
            # The approved bytes, in the record next to the approved path.
            out["exec_digest"] = self.exec_digest
        return out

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
        # exec_digest is deliberately NOT read here. This constructor parses
        # untrusted input (model output, ticket files); a caller-supplied
        # digest would let the model bless its own bytes. Normalization sets
        # the digest from bytes it hashed itself, and only the parent-to-child
        # pipe (from_parent_dict) may carry one across.
        return cls(tool=tool, target=target, args=args)

    @classmethod
    def from_parent_dict(cls, raw: Any) -> "ToolProposal":
        """Rebuild a proposal the gate parent serialized for the child.

        The parent hashes the binary at authorize time and ships the digest
        over a pipe the child cannot tamper with before its own birth, so the
        digest here is gate-generated, not model-supplied. Malformed input is
        still a hard error: the child's first act must not be guessing.
        """
        base = cls.from_dict(raw)
        digest = raw.get("exec_digest")
        if digest is not None and not isinstance(digest, str):
            raise ValueError("proposal.exec_digest must be a string or null")
        return cls(tool=base.tool, target=base.target, args=base.args,
                   exec_digest=digest)
