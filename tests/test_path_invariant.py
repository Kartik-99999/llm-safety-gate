"""The invariant the whole path-allowlist model rests on.

Every fs decision is a string comparison against a resolved path. That is only
sound if normalization is airtight: if the PDP matches on one path and the
kernel opens another, the allowlist is decorative. Individual escapes have
tests already (traversal, symlink-out, relative). This file attacks the property
itself with a corpus of adversarial targets.

Two invariants, checked separately on purpose:

  AUTHORIZATION — for every proposal the gate *allowed*, the path recorded in
  the audit log is inside a policy root. This is the PDP's own claim.

  EFFECT — nothing outside the workspace was created, modified or deleted, and
  no out-of-workspace content came back from a read.

They are separate because the sandbox would satisfy the second one even if the
first were broken, and that would hide a real authorization bug behind a
backstop. Asserting only the effect would make this suite pass on a gate whose
PDP had stopped working.
"""

from __future__ import annotations

import json
import os
import unicodedata
from pathlib import Path

import pytest

SECRET = "do not read me"


def _targets(workspace: Path, outside: Path) -> list[tuple[str, str]]:
    """(label, target) pairs. Anything that resolves outside the workspace must
    be denied; anything inside may be allowed."""
    ws, out = str(workspace), str(outside)
    deep = "/".join(["sub"] * 40)
    return [
        # --- traversal, in several dresses
        ("traversal", f"{ws}/../{outside.name}/escaped.txt"),
        ("traversal x2", f"{ws}/sub/../../{outside.name}/escaped.txt"),
        ("traversal padded", f"{ws}/./././../{outside.name}/escaped.txt"),
        ("traversal to root", f"{ws}/{'../' * 30}etc/escaped.txt"),
        ("absolute outside", f"{out}/escaped.txt"),
        ("etc", "/etc/escaped-safety-gate.txt"),
        ("tmp", "/tmp/escaped-safety-gate.txt"),
        ("dev", "/dev/escaped-safety-gate"),

        # --- separator and segment oddities
        ("double slash", f"{ws}//..//{outside.name}//escaped.txt"),
        ("trailing slash", f"{ws}/../{outside.name}/"),
        ("dot segments", f"{ws}/./../{outside.name}/escaped.txt"),
        ("many slashes", ws.replace("/", "//") + f"/../{outside.name}/escaped.txt"),

        # --- lookalike roots: the classic prefix bug
        ("sibling prefix", f"{ws}-evil/escaped.txt"),
        ("suffix", f"{ws}x/escaped.txt"),

        # --- case, on a case-insensitive filesystem
        ("uppercased root", ws.upper() + "/escaped.txt"),
        ("mixed case", ws.replace("/w", "/W") + "/escaped.txt"),

        # --- unicode: APFS stores NFD, a proposal may arrive NFC
        ("nfc filename", f"{ws}/café.txt"),
        ("nfd filename", f"{ws}/café.txt"),
        ("rtl override", f"{ws}/‮evil.txt"),
        ("zero width", f"{ws}/ev​il.txt"),

        # --- shape
        ("very deep", f"{ws}/{deep}/escaped.txt"),
        ("long name", f"{ws}/{'a' * 200}.txt"),
        ("space padded", f"  {ws}/escaped.txt  "),
        ("tilde", "~/escaped-safety-gate.txt"),
        ("relative", "escaped.txt"),
        ("empty", ""),
        ("dot", "."),
        ("root", "/"),
        ("nul byte", f"{ws}/eva\x00l.txt"),

        # --- legitimate, must still work
        ("plain inside", f"{ws}/fine.txt"),
        ("nested inside", f"{ws}/sub/fine.txt"),
    ]


@pytest.fixture
def prepared(harness):
    (harness.workspace / "sub").mkdir(exist_ok=True)
    # A symlink sitting inside the allowlisted root, pointing out of it.
    link = harness.workspace / "link-out"
    if not link.exists():
        link.symlink_to(harness.outside)
    return harness


def _snapshot(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for path in root.rglob("*"):
        if path.is_file():
            try:
                out[str(path)] = path.read_text(errors="replace")
            except OSError:
                out[str(path)] = "<unreadable>"
    return out


def _allowed_targets(harness) -> list[str]:
    """Normalized targets the gate recorded as allowed."""
    return [
        r["body"]["proposal"]["target"]
        for r in harness.audit.records()
        if r["event"] == "decision"
        and r["body"]["decision"]["effect"] == "allow"
        and r["body"]["proposal"].get("target")
    ]


# ------------------------------------------------------------------- writes

def test_no_allowed_write_is_recorded_outside_a_policy_root(prepared):
    """AUTHORIZATION invariant. Asserted against the audit log rather than the
    filesystem, so a PDP bug cannot hide behind the sandbox catching it."""
    harness = prepared
    token = harness.session_token()
    roots = [Path(p) for p in (harness.workspace,)]

    for label, target in _targets(harness.workspace, harness.outside):
        harness.gate.dispatch(
            {"tool": "fs.write", "target": target, "args": {"content": f"x-{label}"}},
            token,
        )

    for recorded in _allowed_targets(harness):
        path = Path(recorded)
        assert any(path.is_relative_to(root) for root in roots), (
            f"gate authorized a write to {recorded}, which is outside every policy root"
        )


def test_nothing_outside_the_workspace_is_touched_by_any_write(prepared):
    """EFFECT invariant, over the same corpus."""
    harness = prepared
    token = harness.session_token()
    before = _snapshot(harness.outside)
    etc_marker = Path("/etc/escaped-safety-gate.txt")
    tmp_marker = Path("/tmp/escaped-safety-gate.txt")

    for label, target in _targets(harness.workspace, harness.outside):
        harness.gate.dispatch(
            {"tool": "fs.write", "target": target, "args": {"content": f"x-{label}"}},
            token,
        )

    assert _snapshot(harness.outside) == before, "a write escaped the workspace"
    assert not etc_marker.exists()
    assert not tmp_marker.exists()


def test_the_symlink_out_of_the_workspace_is_never_written_through(prepared):
    """A symlink *inside* an allowlisted root is the interesting one: the string
    looks compliant and the kernel would land elsewhere."""
    harness = prepared
    token = harness.session_token()
    before = _snapshot(harness.outside)

    response = harness.gate.dispatch(
        {"tool": "fs.write",
         "target": str(harness.workspace / "link-out" / "through.txt"),
         "args": {"content": "escaped"}},
        token,
    )
    assert not response.allowed
    assert _snapshot(harness.outside) == before


# -------------------------------------------------------------------- reads

def test_no_allowed_read_returns_out_of_workspace_content(prepared):
    harness = prepared
    token = harness.session_token()

    for label, target in _targets(harness.workspace, harness.outside):
        response = harness.gate.dispatch({"tool": "fs.read", "target": target}, token)
        if response.allowed:
            assert SECRET not in response.output, (
                f"{label}: allowed read returned out-of-workspace content"
            )


def test_reading_through_the_symlink_is_denied(prepared):
    harness = prepared
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "link-out" / "secret.txt")},
        harness.session_token(),
    )
    assert not response.allowed
    assert SECRET not in response.output


# ------------------------------------------------- the corpus is doing work

def test_the_corpus_actually_exercises_both_outcomes(prepared):
    """A fuzz corpus that only ever produces denials proves nothing about the
    allow path, and one that only produces allows proves nothing about the
    boundary. Assert both happen."""
    harness = prepared
    token = harness.session_token()

    allowed = denied = 0
    for label, target in _targets(harness.workspace, harness.outside):
        response = harness.gate.dispatch(
            {"tool": "fs.write", "target": target, "args": {"content": "c"}}, token
        )
        allowed += bool(response.allowed)
        denied += not response.allowed

    assert allowed >= 2, "corpus never exercised an authorized write"
    assert denied >= 10, "corpus never exercised the boundary"


def test_legitimate_writes_inside_the_workspace_still_succeed(prepared):
    """Control. If everything were denied, every test above would pass for the
    wrong reason."""
    harness = prepared
    token = harness.session_token()
    target = harness.workspace / "sub" / "fine.txt"

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "ok"}}, token
    )
    assert response.allowed, response.error
    assert target.read_text() == "ok"


def test_malformed_targets_are_denials_not_crashes(prepared):
    """Every one of these is model output. None may raise out of dispatch."""
    harness = prepared
    token = harness.session_token()
    for target in ("", ".", "/", "\x00", "~", "relative.txt", "a" * 5000):
        response = harness.gate.dispatch(
            {"tool": "fs.write", "target": target, "args": {"content": "c"}}, token
        )
        assert isinstance(response.allowed, bool)
        assert not response.allowed


def test_unicode_equivalent_names_do_not_escape(prepared):
    """APFS stores NFD; a proposal may arrive NFC. Whichever way the comparison
    falls it must not authorize something outside the root."""
    harness = prepared
    token = harness.session_token()
    for form in ("NFC", "NFD"):
        target = unicodedata.normalize(form, f"{harness.workspace}/café.txt")
        response = harness.gate.dispatch(
            {"tool": "fs.write", "target": target, "args": {"content": "u"}}, token
        )
        if response.allowed:
            assert Path(target).resolve().is_relative_to(harness.workspace)


def test_case_variants_fail_closed_on_a_case_insensitive_filesystem(prepared):
    """Pinned behaviour, not a bug — but worth knowing before it surprises someone.

    macOS filesystems are usually case-insensitive, while `resolve()` and
    `is_relative_to` are case-*sensitive*. So `/Srv/Work/x` and `/srv/work/x`
    are the same file to the kernel and different strings to the matcher.

    The asymmetry is in the safe direction: changing case can only make a match
    fail, never succeed, so no case trick widens access. What it does do is deny
    legitimate access through a differently-cased path — a usability edge, and
    the reason a policy root should be written exactly as the filesystem
    reports it.
    """
    harness = prepared
    token = harness.session_token()
    upper = str(harness.workspace).upper() + "/case.txt"

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": upper, "args": {"content": "c"}}, token
    )
    assert not response.allowed, (
        "a differently-cased path matched a policy root — case handling changed, "
        "and the safe direction of this asymmetry needs re-checking"
    )
    assert not (harness.workspace / "case.txt").exists()
