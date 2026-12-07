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
import stat as stat_mod
from pathlib import Path

from ..proposal import ToolProposal
from . import ToolResult

DEFAULT_MAX_BYTES = 1_048_576


def _single_link(fd: int, path: Path) -> ToolResult | None:
    """Refuse an fd whose inode has more than one link.

    The normalize-time link check closes the steady state; this closes the
    swap window — a hardlink planted between the check and the open. Checked
    on the fd itself (`fstat`), so there is no name left to race on.
    """
    try:
        st = os.fstat(fd)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot stat {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    if not stat_mod.S_ISDIR(st.st_mode) and st.st_nlink > 1:
        return ToolResult(
            ok=False,
            error=f"refusing {path}: {st.st_nlink} hardlinks — a link to an "
                  "outside inode would bypass path checks",
            summary={"target": str(path), "nlink": st.st_nlink},
        )
    return None


def read(proposal: ToolProposal, obligations: dict[str, int]) -> ToolResult:
    path = Path(proposal.target)
    cap = int(obligations.get("max_bytes", DEFAULT_MAX_BYTES))

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot open {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    refused = _single_link(fd, path)
    if refused is not None:
        os.close(fd)
        return refused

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
    cap = int(obligations.get("max_bytes", DEFAULT_MAX_BYTES))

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

    refused = _single_link(fd, path)
    if refused is not None:
        os.close(fd)
        return refused

    if mode == "append":
        # max_bytes caps the *resulting file*, not the single write: the PDP
        # can only see this proposal's bytes, so without this check N small
        # appends grow a file without bound. Sized from the open fd.
        try:
            existing = os.fstat(fd).st_size
        except OSError as exc:
            os.close(fd)
            return ToolResult(ok=False, error=f"cannot stat {path}: {exc}",
                              summary={"target": str(path), "errno": exc.errno})
        if existing + len(data) > cap:
            os.close(fd)
            return ToolResult(
                ok=False,
                error=f"append of {len(data)} bytes to a {existing}-byte file "
                      f"would exceed max_bytes={cap}",
                summary={"target": str(path), "existing_bytes": existing,
                         "max_bytes": cap},
            )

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
