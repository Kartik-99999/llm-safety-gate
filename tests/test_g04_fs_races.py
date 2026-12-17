"""G04: race-resistant filesystem use.

Every attack below is planted BEFORE the tool runs — deterministic,
no timing, no threads racing the implementation. The pattern mirrors
`test_the_tool_refuses_a_link_planted_after_normalization`: build the
proposal against the pre-swap tree, perform the swap, then call the tool
with the authorized name and assert it refuses.

What each test pins to a specific new mechanism:

- parent-dir → symlink swap: the fd-path leg of `_verify_opened`
  (the one window `O_NOFOLLOW` cannot see).
- fifo leaf: `O_NONBLOCK` (the suite completing proves no hang) plus
  the `S_ISREG` leg.
- directory target: the `S_ISREG` leg turning an EISDIR crash-read
  into a clean refusal.
- hardlink plant on write: the nlink leg on the write path
  (the read path was already covered).
- binary substitution: authorize-time digest pinning plus exec-time
  re-verification; the tampered bytes must never run.
- missing digest: only normalized proposals may execute.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat as stat_mod
import threading
from pathlib import Path

import pytest
from conftest import ALLOWED_BIN, CAT_BIN, SHELL_BIN

from safety_gate.normalize import (
    BINARY_PIN_MAX_BYTES,
    NormalizationError,
    normalize,
)
from safety_gate.proposal import ToolProposal
from safety_gate.tools import fs as fs_mod
from safety_gate.tools.shell import exec_


def _call_guarded(fn, *args, timeout: float = 15.0):
    """Run a tool call that must not block, and prove it did not.

    A swapped-in fifo with a blocking open would hang the suite instead of
    failing the test, so completion itself is part of the assertion.
    """
    box: dict = {}
    worker = threading.Thread(target=lambda: box.update(result=fn(*args)),
                              daemon=True)
    worker.start()
    worker.join(timeout)
    assert not worker.is_alive(), "tool call blocked — a swapped-in special file hung it"
    return box["result"]


# ------------------------------------------------- parent-directory swaps ---

def test_a_parent_swapped_for_a_symlink_cannot_redirect_a_read(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    (ws / "dir").mkdir(parents=True)
    target = ws / "dir" / "file.txt"
    target.write_text("authorized bytes\n")
    outside = base / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("do not read me\n")

    proposal = ToolProposal(tool="fs.read", target=str(target), args={})
    # The swap: the whole parent becomes a link to the outside tree.
    shutil.rmtree(ws / "dir")
    (ws / "dir").symlink_to(outside)

    result = fs_mod.read(proposal, {"max_bytes": 4096})
    assert result.ok is False
    assert "do not read me" not in (result.output or "")
    assert str(outside / "file.txt") in result.error


def test_a_parent_swapped_for_a_symlink_cannot_redirect_a_write(tmp_path):
    base = tmp_path.resolve()
    ws = base / "ws"
    (ws / "dir").mkdir(parents=True)
    target = ws / "dir" / "file.txt"
    target.write_text("authorized bytes\n")
    outside = base / "outside"
    outside.mkdir()
    planted = outside / "file.txt"
    planted.write_text("do not overwrite me\n")

    proposal = ToolProposal(tool="fs.write", target=str(target),
                            args={"content": "pwned", "mode": "overwrite"})
    shutil.rmtree(ws / "dir")
    (ws / "dir").symlink_to(outside)

    result = fs_mod.write(proposal, {"max_bytes": 4096})
    assert result.ok is False
    assert planted.read_text() == "do not overwrite me\n"
    assert str(planted) in result.error


# ------------------------------------------------------------- fifos ----------

def test_a_fifo_leaf_cannot_hang_or_feed_a_read(tmp_path):
    fifo = tmp_path.resolve() / "pipe"
    os.mkfifo(fifo)
    proposal = ToolProposal(tool="fs.read", target=str(fifo), args={})
    result = _call_guarded(fs_mod.read, proposal, {"max_bytes": 4096})
    assert result.ok is False
    assert "regular file" in result.error


def test_a_fifo_leaf_cannot_hang_a_write(tmp_path):
    fifo = tmp_path.resolve() / "pipe"
    os.mkfifo(fifo)
    proposal = ToolProposal(tool="fs.write", target=str(fifo),
                            args={"content": "x", "mode": "overwrite"})
    # No reader exists, so a blocking open would hang here; completion of
    # this call is the non-blocking proof, refusal is the verdict.
    result = _call_guarded(fs_mod.write, proposal, {"max_bytes": 4096})
    assert result.ok is False


# --------------------------------------------------------- directories --------

def test_a_directory_cannot_be_read_as_a_file(tmp_path):
    proposal = ToolProposal(tool="fs.read", target=str(tmp_path.resolve()),
                            args={})
    result = fs_mod.read(proposal, {"max_bytes": 4096})
    assert result.ok is False
    assert "regular file" in result.error


# ---------------------------------------------------------- hardlink plants ---

def test_a_hardlink_planted_after_normalization_cannot_be_written(harness):
    link = harness.workspace / "linked.txt"
    (harness.workspace / "placeholder.txt").write_text("first")
    proposal = ToolProposal(tool="fs.write", target=str(link),
                            args={"content": "pwned", "mode": "overwrite"})
    # Simulate the swap: the authorized name becomes a second link to the
    # outside inode after "normalization".
    os.link(harness.outside / "secret.txt", link)
    result = fs_mod.write(proposal, {"max_bytes": 4096})
    assert result.ok is False
    assert "hardlink" in result.error
    assert (harness.outside / "secret.txt").read_text() == "do not read me\n"


# ------------------------------------------------- binary digest pinning -------

def test_normalize_pins_the_digest_of_the_authorized_bytes():
    raw = ToolProposal(tool="shell.exec", target=ALLOWED_BIN,
                       args={"argv": [ALLOWED_BIN, "--version"]})
    pinned = normalize(raw)
    assert pinned.exec_digest == hashlib.sha256(
        Path(ALLOWED_BIN).read_bytes()).hexdigest()


def test_a_binary_over_the_pinning_limit_is_not_authorized(tmp_path):
    big = tmp_path.resolve() / "huge"
    with open(big, "wb") as fh:
        fh.write(b"\x7fELF")  # native magic: reach the size check, not F11
        fh.truncate(BINARY_PIN_MAX_BYTES + 1)
    big.chmod(0o755)
    raw = ToolProposal(tool="shell.exec", target=str(big),
                       args={"argv": [str(big)]})
    with pytest.raises(NormalizationError, match="pinning limit"):
        normalize(raw)


def test_a_model_supplied_digest_is_dropped_not_trusted():
    parsed = ToolProposal.from_dict({
        "tool": "shell.exec", "target": ALLOWED_BIN,
        "args": {"argv": [ALLOWED_BIN]}, "exec_digest": "forged",
    })
    assert parsed.exec_digest is None


def test_the_parent_pipe_carries_the_pinned_digest():
    pinned = ToolProposal(tool="shell.exec", target=ALLOWED_BIN,
                          args={"argv": [ALLOWED_BIN]}, exec_digest="abc123")
    rebuilt = ToolProposal.from_parent_dict(pinned.as_dict())
    assert rebuilt.exec_digest == "abc123"
    with pytest.raises(ValueError, match="exec_digest"):
        ToolProposal.from_parent_dict({
            "tool": "shell.exec", "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN]}, "exec_digest": 42,
        })


def _script(path: Path, marker: Path) -> None:
    path.write_text(f"#!{SHELL_BIN}\ntouch {marker}\n")
    path.chmod(0o755)


def test_exec_refuses_a_proposal_without_a_pinned_digest(tmp_path):
    base = tmp_path.resolve()
    marker = base / "ran"
    binary = base / "tool.sh"
    _script(binary, marker)
    # Hand-built, never normalized: no digest, no execution.
    raw = ToolProposal(tool="shell.exec", target=str(binary),
                       args={"argv": [str(binary)]})
    result = exec_(raw, {"timeout_seconds": 5})
    assert result.ok is False
    assert "no authorize-time digest" in result.error
    assert not marker.exists()


def test_exec_refuses_a_binary_substituted_after_authorization(tmp_path):
    base = tmp_path.resolve()
    new_marker = base / "new_ran"
    binary = base / "tool"
    # Authorize real machine code (scripts are refused as targets since
    # G11/F11); substitute a marker-touching script — the mismatch must
    # refuse before anything executes, so the marker never lands.
    shutil.copy(CAT_BIN, binary)
    binary.chmod(0o755)
    pinned = normalize(ToolProposal(tool="shell.exec", target=str(binary),
                                    args={"argv": [str(binary)]}))
    # The substitution: same name, different bytes.
    _script(binary, new_marker)
    assert stat_mod.S_ISREG(binary.stat().st_mode)

    result = exec_(pinned, {"timeout_seconds": 5})
    assert result.ok is False
    assert "changed since authorization" in result.error
    # Neither the authorized bytes nor the substituted bytes ran.
    assert not new_marker.exists()


def test_exec_reports_which_bytes_ran(tmp_path):
    import sys

    base = tmp_path.resolve()
    data = base / "data.txt"
    data.write_text("hello\n")
    # Real machine code in place (scripts are refused as targets since
    # G11/F11; a *copy* of a platform binary is SIGKILLed by macOS, so
    # the target is the system binary itself): stdout observably proves
    # these bytes ran, and the summary hash must equal the pin.
    binary = Path(CAT_BIN)
    pinned = normalize(ToolProposal(tool="shell.exec", target=str(binary),
                                    args={"argv": [str(binary), str(data)]}))
    result = exec_(pinned, {"timeout_seconds": 5})
    assert result.ok is True
    assert result.output == "hello\n"
    assert result.summary["binary_sha256"] == pinned.exec_digest
    expected_method = "verified-fd" if sys.platform == "linux" else "verified-path"
    assert result.summary["exec_method"] == expected_method
