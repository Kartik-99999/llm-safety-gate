"""G09: direct tool tests — in-process, no sandbox.

Dispatch runs tools in a sandboxed child, which parent-side coverage
cannot see; these tests pin the same behaviors where they can be
measured, and cover the genuinely untested paths (missing-parent
refusal, I/O fault returns). G04 owns _verify_opened; this file does
not re-test it.
"""

from __future__ import annotations

import os
from unittest import mock

import pytest

from safety_gate.normalize import normalize
from safety_gate.proposal import ToolProposal
from safety_gate.tools import fs as fs_mod

ROOT_SKIP = pytest.mark.skipif(os.geteuid() == 0,
                               reason="root ignores file permissions")


def _read(target: str, max_bytes: int = 4096):
    proposal = normalize(ToolProposal("fs.read", target))
    return fs_mod.read(proposal, {"max_bytes": max_bytes})


def _write(target: str, content: str, mode: str = "overwrite",
           max_bytes: int = 4096):
    proposal = normalize(ToolProposal(
        "fs.write", target, {"content": content, "mode": mode}))
    return fs_mod.write(proposal, {"max_bytes": max_bytes})


# ------------------------------------------------------------------ write

def test_write_refuses_a_missing_parent_and_creates_nothing(tmp_path):
    target = tmp_path / "no-such-dir" / "file.txt"
    result = _write(str(target), "x")
    assert result.ok is False
    assert "does not exist" in result.error
    assert not target.parent.exists()


def test_append_within_cap_writes_and_reports(tmp_path):
    target = tmp_path / "log.txt"
    target.write_text("ab")
    result = _write(str(target), "cd", mode="append", max_bytes=10)
    assert result.ok is True
    assert target.read_text() == "abcd"
    assert result.summary["mode"] == "append"
    assert result.summary["bytes_written"] == 2


def test_append_over_cap_refuses_with_existing_bytes(tmp_path):
    target = tmp_path / "log.txt"
    target.write_text("0123456789")
    result = _write(str(target), "more", mode="append", max_bytes=10)
    assert result.ok is False
    assert "exceed" in result.error
    assert result.summary["existing_bytes"] == 10
    assert target.read_text() == "0123456789"  # untouched


def test_overwrite_replaces_content(tmp_path):
    target = tmp_path / "f.txt"
    target.write_text("old-content-here")
    result = _write(str(target), "new")
    assert result.ok is True
    assert target.read_text() == "new"


@ROOT_SKIP
def test_write_into_unwritable_dir_returns_not_raises(tmp_path):
    target = tmp_path / "f.txt"
    os.chmod(tmp_path, 0o555)
    try:
        result = _write(str(target), "x")
    finally:
        os.chmod(tmp_path, 0o755)
    assert result.ok is False
    assert "Permission denied" in result.error


# ------------------------------------------------------------------- read

def test_read_missing_file_returns_not_raises(tmp_path):
    result = _read(str(tmp_path / "nope.txt"))
    assert result.ok is False
    assert result.output == ""
    assert "No such file" in result.error


def test_read_truncates_at_cap_and_says_so(tmp_path):
    target = tmp_path / "big.txt"
    target.write_text("0123456789abcdef")
    result = _read(str(target), max_bytes=10)
    assert result.ok is True
    assert result.output == "0123456789"
    assert result.summary["truncated"] is True
    assert result.summary["bytes_read"] == 10


def test_read_untruncated_reports_full_size(tmp_path):
    target = tmp_path / "small.txt"
    target.write_text("hi")
    result = _read(str(target), max_bytes=4096)
    assert result.ok is True
    assert result.summary["truncated"] is False
    assert result.summary["bytes_read"] == 2


# ------------------------------------------------------- injected I/O faults

def test_read_survives_fstat_failure(tmp_path):
    # Context-managed patch, not monkeypatch: os.fstat is global, and
    # pytest's own capture machinery calls it during teardown — the
    # patch must be gone before this function returns.
    target = tmp_path / "f.txt"
    target.write_text("x")
    with mock.patch.object(os, "fstat",
                           side_effect=OSError("simulated fstat failure")):
        result = _read(str(target))
    assert result.ok is False
    assert "simulated fstat failure" in result.error


def test_read_survives_read_failure(tmp_path):
    target = tmp_path / "f.txt"
    target.write_text("x")
    with mock.patch.object(os, "fdopen",
                           side_effect=OSError("simulated read failure")):
        result = _read(str(target))
    assert result.ok is False
    assert "simulated read failure" in result.error
