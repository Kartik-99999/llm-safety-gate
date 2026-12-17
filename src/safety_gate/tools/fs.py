"""File read/write.

Paths arrive fully resolved (see `normalize`), so by the time we get here the
policy match and the path we are about to open are the same string. The gap
that leaves is timing: something could swap the path between the check and
the open. Three layers close it:

- `O_NOFOLLOW` on the final component: after `resolve()` the leaf is never
  legitimately a symlink, so if it is one now, it became one after the
  decision was made.
- `O_NONBLOCK`: a fifo swapped in for the leaf cannot hang the open or the
  read/write; combined with the S_ISREG check below it is refused instead.
- `_verify_opened` on the open fd: one `fstat` sample proving the fd is a
  regular file (`S_ISREG` — no fifos, directories, or device nodes) with a
  single link, plus a reverse lookup of the fd's own path
  (`/proc/self/fd` on Linux, `F_GETPATH` on macOS) proving the opened file
  still lives at the authorized name — which closes the swapped-parent
  window `O_NOFOLLOW` cannot see.

Every check reads the fd, never the name, so there is nothing left to race
on after the open. Anything unverifiable is a refusal, never a pass.
"""

from __future__ import annotations

import hashlib
import os
import stat as stat_mod
import sys
from pathlib import Path

from ..proposal import ToolProposal
from . import ToolResult

DEFAULT_MAX_BYTES = 1_048_576


def _fd_realpath(fd: int) -> str | None:
    """The kernel's own name for an open fd, or None if unknowable.

    Linux reads /proc/self/fd; macOS asks F_GETPATH. None (or any failure)
    means the caller must refuse: an fd whose name cannot be confirmed is an
    fd that might not be the authorized file.
    """
    if sys.platform == "darwin":
        try:
            import fcntl
            op = getattr(fcntl, "F_GETPATH", None)
            if op is None:
                return None
            raw = fcntl.fcntl(fd, op, b"\x00" * 1024)
        except OSError:
            return None
        return raw.split(b"\x00")[0].decode("utf-8", errors="surrogateescape")
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None


def _verify_opened(fd: int, path: Path) -> ToolResult | None:
    """Refuse an fd that is not the authorized regular file. None means go.

    One `fstat` sample, read coherently, then three questions about it:

    1. Is it a regular file? Anything else — fifo, directory, device node,
       socket — is either a hang, a type-confusion read, or a device opened
       for I/O, none of which a file tool should ever touch.
    2. Does it have exactly one link? The normalize-time check closes the
       steady state; this closes the swap window — a hardlink planted
       between the check and the open. (Directories, which always carry
       extra links, never reach this question: rule 1 refuses them first.)
    3. Is it still at the authorized name? The fd's kernel-reported path
       must equal the resolved target. A swapped parent directory — the one
       window `O_NOFOLLOW` cannot see — lands the open on an inode whose
       true path differs, and that fails here.

    All three read the fd, never the name, so there is nothing left to race
    on. `path` arrives resolved from normalize; both sides are canonical,
    which is what makes the string comparison meaningful.
    """
    try:
        st = os.fstat(fd)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot stat {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    if not stat_mod.S_ISREG(st.st_mode):
        return ToolResult(
            ok=False,
            error=f"refusing {path}: not a regular file — a swapped-in "
                  "special file would turn this read/write into something "
                  "other than file I/O",
            summary={"target": str(path), "mode": oct(st.st_mode)},
        )

    if st.st_nlink > 1:
        return ToolResult(
            ok=False,
            error=f"refusing {path}: {st.st_nlink} hardlinks — a link to an "
                  "outside inode would bypass path checks",
            summary={"target": str(path), "nlink": st.st_nlink},
        )

    actual = _fd_realpath(fd)
    expected = str(path)
    match = actual == expected
    if not match and actual is not None and sys.platform == "darwin":
        # macOS filesystems are usually case-insensitive: the kernel may
        # report the on-disk case while the authorized name used another.
        # Exact match first, folded comparison only as a documented
        # fallback — and only on darwin, where the filesystem earns it.
        match = actual.lower() == expected.lower()
    if not match:
        return ToolResult(
            ok=False,
            error=f"refusing {path}: opened file is actually "
                  f"{actual if actual is not None else '<unverifiable>'} — "
                  "the path moved between authorization and open",
            summary={"target": str(path), "fd_path": actual},
        )
    return None


def read(proposal: ToolProposal, obligations: dict[str, int]) -> ToolResult:
    path = Path(proposal.target)
    cap = int(obligations.get("max_bytes", DEFAULT_MAX_BYTES))

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot open {path}: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    refused = _verify_opened(fd, path)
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

    # No O_TRUNC here: truncation is a write, and no byte may change until
    # _verify_opened has proven this fd is the authorized file. Truncating at
    # open would wipe a swapped-in victim before the refusal below.
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if mode == "append":
        flags |= os.O_APPEND

    existed = path.exists()
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        return ToolResult(ok=False, error=f"cannot open {path} for writing: {exc}",
                          summary={"target": str(path), "errno": exc.errno})

    refused = _verify_opened(fd, path)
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

    if mode == "overwrite":
        # The fd is verified above; only now may existing bytes change.
        try:
            os.ftruncate(fd, 0)
        except OSError as exc:
            os.close(fd)
            return ToolResult(ok=False, error=f"cannot truncate {path}: {exc}",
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
