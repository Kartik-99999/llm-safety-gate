"""File read/write.

Paths arrive fully resolved (see `normalize`), so by the time we get here the
policy match and the path we are about to open are the same string. The one
gap that leaves is timing: something could swap the leaf for a symlink between
the check and the open. `O_NOFOLLOW` on the final component closes that —
after `resolve()` the leaf is never legitimately a symlink, so if it is one
now, it became one after the decision was made.

Residual, stated plainly: a swap of a *parent directory* in the same window is
not caught here. Fixing that properly means opening the path component by
component with `openat`, or putting the whole thing behind an OS sandbox —
which is the P1 sandbox item, and the right place for it.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from ..proposal import ToolProposal
from . import ToolResult

DEFAULT_MAX_BYTES = 1_048_576


def read(proposal: ToolProposal, obligations: dict[str, int]) -> ToolResult:
    path = Path(proposal.target)
    cap = int(obligations.get("max_bytes", DEFAULT_MAX_BYTES))

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot open {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    try:
        with os.fdopen(fd, "rb") as fh:
            # One byte past the cap, so truncation is detectable rather than
            # silent. A tool that quietly returns 99% of a file is worse than
            # one that says it truncated.
            raw = fh.read(cap + 1)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot read {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    truncated = len(raw) > cap
    if truncated:
        raw = raw[:cap]

    text = raw.decode("utf-8", errors="replace")
    return ToolResult(
        ok=True,
        output=text,
        summary={
            "target": str(path),
            "bytes_read": len(raw),
            "truncated": truncated,
            "max_bytes": cap,
            "content_sha256": hashlib.sha256(raw).hexdigest(),
        },
    )


def write(proposal: ToolProposal, obligations: dict[str, int]) -> ToolResult:
    path = Path(proposal.target)
    content: str = proposal.args["content"]
    mode: str = proposal.args.get("mode", "overwrite")
    data = content.encode("utf-8")

    if not path.parent.is_dir():
        # Not creating parents on the model's say-so. Bringing a new directory
        # tree into existence is a bigger action than "write a file", and it
        # would let a write land somewhere no reviewer had ever looked at.
        return ToolResult(
            ok=False,
            error=f"parent directory {path.parent} does not exist; "
                  "the gate will not create directories implicitly",
            summary={"target": str(path)},
        )

    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
    flags |= os.O_APPEND if mode == "append" else os.O_TRUNC

    existed = path.exists()
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot open {path} for writing: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    try:
        with os.fdopen(fd, "ab" if mode == "append" else "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot write {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    return ToolResult(
        ok=True,
        output=f"wrote {len(data)} bytes to {path}",
        summary={
            "target": str(path),
            "bytes_written": len(data),
            "mode": mode,
            "created": not existed,
            "content_sha256": hashlib.sha256(data).hexdigest(),
        },
    )
