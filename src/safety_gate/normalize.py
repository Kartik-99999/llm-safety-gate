"""Turn a proposal into its one true form, before anyone decides anything.

Every check downstream — the policy match, the scope match, the digest an
operator approves — has to run against the same canonical value. If the PDP
matched on the string the model emitted and the PEP acted on the path the OS
resolved, they would be authorizing and performing different things: the model
proposes `/srv/work/../../etc/passwd`, the allowlist sees a path under
`/srv/work`, and the kernel opens `/etc/passwd`.

So normalization happens once, first, and the normalized proposal is what gets
matched, digested, logged, and executed. Anything that cannot be normalized is
a denial — never a pass-through of the raw value.
"""

from __future__ import annotations

import hashlib
import os
import stat as stat_mod
from pathlib import Path
from typing import Any

from .proposal import ToolProposal

PATH_TOOLS = frozenset({"fs.read", "fs.write"})

# Largest binary the gate will pin a digest to. Hashing is authorize-time
# work the model triggers per dispatch, so it must be bounded; anything
# bigger is refused rather than hashed unboundedly. 64 MiB is far above any
# legitimate allowlisted CLI tool.
BINARY_PIN_MAX_BYTES = 64 * 1024 * 1024

# First bytes the kernel will execute as machine code: ELF on Linux,
# Mach-O (thin 32/64-bit both endians, fat/universal) on macOS. Anything
# else with +x is a script — and a script named `ls` would execute its
# shebang interpreter with argv the grammar validated but the script
# ignores, bypassing the interpreter block by name (G11 review F11).
_EXEC_MAGICS = frozenset({
    b"\x7fELF",
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
})


def _hash_binary(path: Path) -> str:
    """sha256 of the bytes at `path`, opened race-consciously.

    O_NOFOLLOW (a swapped-in link fails closed), O_NONBLOCK (a swapped-in
    fifo cannot hang authorization), S_ISREG on the fd (only regular files
    are hashable bytes), and an executable-magic check (only machine code
    is pinnable — no scripts). Raises NormalizationError on anything else.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise NormalizationError(
            f"target {path} cannot be opened for pinning: {exc}") from exc
    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise NormalizationError(
                f"target {path} cannot be stated for pinning: {exc}") from exc
        if not stat_mod.S_ISREG(st.st_mode):
            raise NormalizationError(
                f"target {path} is not a regular file — refusing to pin")
        try:
            magic = os.read(fd, 4)
            os.lseek(fd, 0, os.SEEK_SET)
        except OSError as exc:
            raise NormalizationError(
                f"target {path} cannot be read for pinning: {exc}") from exc
        if magic not in _EXEC_MAGICS:
            raise NormalizationError(
                f"target {path} is not a native executable (unrecognized "
                "magic) — scripts cannot be allowlisted by binary name")
        h = hashlib.sha256()
        remaining = BINARY_PIN_MAX_BYTES + 1
        while remaining > 0:
            try:
                chunk = os.read(fd, min(65536, remaining))
            except OSError as exc:
                raise NormalizationError(
                    f"target {path} cannot be read for pinning: {exc}") from exc
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
        else:
            # Loop ran out of budget before EOF: the file is bigger than the
            # pinning limit. (EOF takes the `break` above and skips this.)
            raise NormalizationError(
                f"target {path} exceeds the {BINARY_PIN_MAX_BYTES}-byte "
                "pinning limit — refusing an unbounded authorize-time hash")
        return h.hexdigest()
    finally:
        os.close(fd)


class NormalizationError(Exception):
    """The proposal could not be reduced to a canonical form. Fail closed."""


def _require_absolute(raw: str, what: str) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        raise NormalizationError(
            f"{what} must be an absolute path, got {raw!r}. Relative paths "
            "would resolve against the gate process's cwd, which is not "
            "something the model's output should get to reinterpret."
        )
    if "\x00" in raw:
        raise NormalizationError(f"{what} contains a NUL byte")
    return path


def normalize(proposal: ToolProposal) -> ToolProposal:
    """Return a canonicalized copy. Raises NormalizationError."""
    if proposal.tool in PATH_TOOLS:
        return _normalize_path_tool(proposal)
    if proposal.tool == "shell.exec":
        return _normalize_shell(proposal)
    # Unknown tools are normalized to themselves; the PDP rejects them by name.
    # Doing it there rather than here keeps the "unknown tool" denial in one
    # place with a proper reason code.
    return proposal


def _normalize_path_tool(proposal: ToolProposal) -> ToolProposal:
    raw = _require_absolute(proposal.target, "target")

    # resolve() collapses `..` and follows symlinks along the whole path.
    # strict=False so a not-yet-existing file can still be a write target;
    # the components that do exist are still resolved, so a symlinked parent
    # directory cannot smuggle the path outside an allowlisted root.
    # Wrapped like the shell branch: a symlink loop raises RuntimeError,
    # and only NormalizationError may escape this function.
    try:
        resolved = raw.resolve()
    except (OSError, RuntimeError) as exc:
        raise NormalizationError(
            f"target {proposal.target!r} does not resolve: {exc}") from exc

    # resolve() sees symlinks, not hardlinks: a hardlink inside the workspace
    # to an inode outside it reads and writes straight through every path
    # check. Refuse multi-link targets here for a clean denial; tools/fs.py
    # re-checks on the open fd so a link swapped in after this check is still
    # caught. (Missing paths cannot be links yet; O_CREAT without O_EXCL on
    # an attacker-planted link is covered by the open-time check.)
    try:
        # Directories always have nlink > 1 (their `.` entries) and cannot be
        # hardlinked, so the check applies to non-directories only.
        st = resolved.stat() if resolved.exists() else None
        if st is not None and not resolved.is_dir() and st.st_nlink > 1:
            raise NormalizationError(
                f"target {resolved} has {st.st_nlink} hardlinks — refusing: a "
                "link to an outside inode would bypass path checks. Copy the "
                "file to a fresh inode instead."
            )
    except OSError as exc:
        raise NormalizationError(f"target {resolved} cannot be stated: {exc}") from exc

    args: dict[str, Any] = dict(proposal.args)
    if proposal.tool == "fs.write":
        content = args.get("content")
        if not isinstance(content, str):
            raise NormalizationError("fs.write requires args.content as a string")
        # Size is measured in encoded bytes, because that is what lands on
        # disk and what the policy's max_bytes is about.
        args["content_bytes"] = len(content.encode("utf-8"))
        mode = args.get("mode", "overwrite")
        if mode not in ("overwrite", "append"):
            raise NormalizationError(
                f"fs.write args.mode must be 'overwrite' or 'append', got {mode!r}"
            )
        args["mode"] = mode
    elif proposal.tool == "fs.read":
        unknown = set(args) - {"max_bytes"}
        if unknown:
            raise NormalizationError(f"fs.read: unexpected args {sorted(unknown)}")

    return ToolProposal(tool=proposal.tool, target=str(resolved), args=args)


def _normalize_shell(proposal: ToolProposal) -> ToolProposal:
    binary = _require_absolute(proposal.target, "target")

    try:
        # strict: the binary has to exist now, and we match policy against its
        # real path. Otherwise `ln -s /bin/bash ~/ls` walks straight through an
        # allowlist that names /bin/ls.
        resolved = binary.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise NormalizationError(f"target {proposal.target!r} does not resolve: {exc}") from exc

    if not resolved.is_file():
        raise NormalizationError(f"target {resolved} is not a regular file")
    if not os.access(resolved, os.X_OK):
        raise NormalizationError(f"target {resolved} is not executable")

    argv = proposal.args.get("argv", [])
    if not isinstance(argv, list) or not argv:
        raise NormalizationError("shell.exec requires args.argv as a non-empty list")
    if not all(isinstance(a, str) for a in argv):
        raise NormalizationError("shell.exec args.argv entries must all be strings")
    if any("\x00" in a for a in argv):
        raise NormalizationError("shell.exec args.argv contains a NUL byte")

    unknown = set(proposal.args) - {"argv", "cwd"}
    if unknown:
        raise NormalizationError(f"shell.exec: unexpected args {sorted(unknown)}")

    cwd = proposal.args.get("cwd")
    if cwd is not None:
        try:
            cwd_path = _require_absolute(cwd, "args.cwd").resolve()
        except (OSError, RuntimeError) as exc:
            raise NormalizationError(
                f"args.cwd {cwd!r} does not resolve: {exc}") from exc
        if not cwd_path.is_dir():
            raise NormalizationError(f"args.cwd {cwd_path} is not a directory")
        cwd = str(cwd_path)

    # argv[0] is pinned to the resolved binary. A process that reads its own
    # argv[0] to decide what to be (busybox-style multi-call binaries) must not
    # be steerable by the model into behaving as something else.
    args: dict[str, Any] = {"argv": [str(resolved), *argv[1:]]}
    if cwd is not None:
        args["cwd"] = cwd

    # The bytes being authorized, pinned now and re-checked at exec. This is
    # the check-time sample: a binary swapped between here and execution is
    # caught by the exec-time re-hash, which fails closed on mismatch.
    exec_digest = _hash_binary(resolved)

    return ToolProposal(tool=proposal.tool, target=str(resolved), args=args,
                        exec_digest=exec_digest)
