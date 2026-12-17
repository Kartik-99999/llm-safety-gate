"""Tool implementations — the only code in this project that touches the machine.

Nothing here checks authorization, and nothing here is importable by the agent.
A tool assumes it has already been permitted and simply does the thing, under
the obligations the PDP attached. Keeping the check out of the tool is what
makes "the model has no direct execution path" a structural property rather
than a convention: there is exactly one caller, `pep.dispatch`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..proposal import ToolProposal


@dataclass
class ToolResult:
    """What happened.

    `summary` is safe to put in the audit log. `output` is the payload handed
    back to the agent and is deliberately *not* logged verbatim — an audit log
    that inlines every file read becomes both a privacy problem and unreadable.
    The summary records a digest and a byte count instead.
    """

    ok: bool
    summary: dict[str, Any] = field(default_factory=dict)
    output: str = ""
    error: str = ""


ToolFn = Callable[[ToolProposal, dict[str, int]], ToolResult]


def _registry() -> dict[str, ToolFn]:
    from . import fs, shell

    return {
        "fs.read": fs.read,
        "fs.write": fs.write,
        "shell.exec": shell.exec_,
    }


def get(tool: str) -> ToolFn | None:
    return _registry().get(tool)
