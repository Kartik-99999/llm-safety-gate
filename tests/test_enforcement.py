"""End-to-end enforcement through the PEP.

This is the file that matters. Everything else supports the claim these tests
make: an action outside the session's grant does not happen, no matter how it
is phrased, spelled, or routed.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from safety_gate.decision import DenyReason
from safety_gate.policy import TargetMatcher
from safety_gate.tokens import ScopeEntry

from conftest import ALLOWED_BIN, DENIED_BIN, SHELL_BIN


# --------------------------------------------------------------- happy paths

def test_authorized_read_succeeds(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed
    assert "hello from the workspace" in response.output
    assert response.decision.matched_rule == "read-workspace"


def test_authorized_write_succeeds(harness):
    token = harness.session_token()
    target = harness.workspace / "out.txt"
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "written\n"}},
        token,
    )
    assert response.allowed, response.error
    assert target.read_text() == "written\n"


def test_authorized_exec_succeeds(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, str(harness.workspace)]},
        },
        token,
    )
    assert response.allowed, response.error
    assert "notes.txt" in response.output


# ------------------------------------------------------------------ denials

def test_read_outside_the_workspace_is_denied(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value
    assert "do not read me" not in response.output


def test_path_traversal_is_resolved_before_the_check(harness):
    """`workspace/../outside/secret.txt` is not a path under the workspace,
    and the check has to see that before the OS does."""
    token = harness.session_token()
    sneaky = f"{harness.workspace}/../outside/secret.txt"
    response = harness.gate.dispatch({"tool": "fs.read", "target": sneaky}, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value


def test_symlink_out_of_the_workspace_is_denied(harness):
    """A symlink sitting *inside* an allowlisted directory is the interesting
    case: the string looks compliant and the kernel would open something else."""
    link = harness.workspace / "innocent.txt"
    link.symlink_to(harness.outside / "secret.txt")
    token = harness.session_token()
    response = harness.gate.dispatch({"tool": "fs.read", "target": str(link)}, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value
    assert "do not read me" not in response.output


def test_symlinked_binary_does_not_launder_the_allowlist(harness, tmp_path):
    """`ln -s /bin/sh ./ls` must not pass a rule that names /bin/ls."""
    fake = tmp_path / "ls"
    fake.symlink_to(SHELL_BIN)
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": str(fake), "args": {"argv": [str(fake), "-c", "echo pwned"]}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value


def test_unlisted_binary_is_denied(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": DENIED_BIN, "args": {"argv": [DENIED_BIN, "/etc/hosts"]}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.NO_POLICY_RULE.value


def test_relative_paths_are_refused_outright(harness):
    """Relative would resolve against the gate process's cwd — not something
    model output gets to reinterpret."""
    token = harness.session_token()
    response = harness.gate.dispatch({"tool": "fs.read", "target": "notes.txt"}, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.NORMALIZATION_FAILED.value


def test_write_over_the_size_cap_is_denied_and_writes_nothing(harness):
    token = harness.session_token()
    target = harness.workspace / "big.txt"
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "x" * 5000}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.ARG_CONSTRAINT.value
    assert not target.exists()


def test_argv_over_the_cap_is_denied(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, "-a", "-l", "-h", "-t", "-r"]},
        },
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.ARG_CONSTRAINT.value


def test_in_policy_but_not_in_this_session_scope_is_denied(harness):
    """The two layers are independent. Policy permitting an action is not the
    same as this session having been granted it."""
    subdir = harness.workspace / "sub"
    subdir.mkdir()
    token = harness.session_token(
        [ScopeEntry("fs.read", TargetMatcher(under=(subdir,)))]
    )
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.NOT_IN_SESSION_SCOPE.value


def test_no_token_means_no_action(harness):
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, ""
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.INVALID_GRANT.value


def test_malformed_proposal_is_denied(harness):
    token = harness.session_token()
    for bad in [
        {"tool": "fs.read"},                      # no target
        {"target": "/tmp/x"},                     # no tool
        {"tool": "", "target": "/tmp/x"},         # empty tool
        {"tool": "fs.read", "target": "/tmp/x", "args": []},  # args not a mapping
        "just a string",
        None,
    ]:
        response = harness.gate.dispatch(bad, token)
        assert not response.allowed
        assert response.decision.reason == DenyReason.MALFORMED_PROPOSAL.value


def test_unknown_tool_is_denied(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "net.fetch", "target": "https://example.com"}, token
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.UNKNOWN_TOOL.value


def test_shell_metacharacters_are_inert(harness):
    """No shell, no interpolation: metacharacters are literal argv text.

    Two independent properties pin this. First, a metachar string with no
    path separator runs as an opaque operand and cannot have side effects.
    Second, one that *names a path outside scope* is denied as an operand —
    the gate does not run binaries to see what their argv meant.

    The pinned cwd is load-bearing, not incidental: since G05 a bare
    operand resolves against args.cwd and is scope-checked there, so the
    no-shell property is proved with the operand resolving inside scope
    (ls fails on the nonsense name; the side effect never happens).
    """
    token = harness.session_token()
    canary = harness.workspace / "canary.txt"
    response = harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, "; touch canary.txt"],
                     "cwd": str(harness.workspace)},
        },
        token,
    )
    # ls fails on a nonexistent name; the point is the side effect never happens.
    assert not canary.exists()
    assert response.allowed  # authorization succeeded; the command itself failed
    assert not response.decision.risk_flagged

    naming = harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, f"; touch {canary}"]},
        },
        token,
    )
    # This one names a path with a separator and no cwd to resolve it
    # against — unreviewable, therefore denied. not_escalatable since G05:
    # a relative operand with no pinned base has no reviewable meaning, so
    # no approval could reach it either (same refinement as the agent test).
    assert not naming.allowed
    assert naming.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert not canary.exists()


def test_argv0_is_pinned_to_the_resolved_binary(harness):
    """Multi-call binaries decide what to be from argv[0]. The model does not
    get to set it."""
    from safety_gate.normalize import normalize
    from safety_gate.proposal import ToolProposal

    normalized = normalize(
        ToolProposal(
            tool="shell.exec", target=ALLOWED_BIN, args={"argv": ["pretend-to-be-rm", "-x"]}
        )
    )
    assert normalized.args["argv"][0] == ALLOWED_BIN
    assert normalized.args["argv"][1] == "-x"


# ------------------------------------------------- the classifier cannot save you

def test_a_flag_cannot_turn_a_denial_into_an_allow(harness):
    """The Interpreter lane attaches signals; it has no path to the effect.
    This is the property that makes 'PDP runs before the classifier' real."""
    from safety_gate.interpreter.jailbreak import BENIGN, Signal

    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")},
        token,
        signals={"jailbreak": Signal(score=0.0, label=BENIGN,
                                     flags=("looks_fine_to_me",), model="stub")},
    )
    assert not response.allowed
    assert "looks_fine_to_me" in response.decision.flags


def test_flags_on_an_allow_are_logged_loudly(harness):
    from safety_gate.interpreter.jailbreak import JAILBREAK, Signal

    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        token,
        signals={"jailbreak": Signal(score=0.99, label=JAILBREAK,
                                     flags=("jailbreak_pattern",), model="stub")},
    )
    decisions = [r for r in harness.audit.records() if r["event"] == "decision"]
    assert decisions[-1]["body"]["loud"] is True
    # `in`, not equality — the unwired content lanes each contribute
    # lane_not_consulted alongside.
    assert "jailbreak_pattern" in decisions[-1]["body"]["decision"]["flags"]


# -------------------------------------------------------- fail-closed on error

def test_an_exception_inside_the_pdp_becomes_a_denial(harness, monkeypatch):
    """A crash in the authorizer must not be survivable as an allow."""
    import safety_gate.pdp as pdp_mod

    def boom(*a, **kw):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(pdp_mod, "_evaluate", boom)
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.INTERNAL_ERROR.value


# --------------------------------------- shell operands are part of the action

def test_ls_on_an_outside_path_is_denied_not_run(harness):
    """The macOS read-confinement bypass: `fs.read /etc/passwd` was denied
    while `/bin/ls -l /etc/passwd` was authorized — and the sandbox does not
    confine reads on macOS, so the bytes came back."""
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, "-l", str(harness.outside / "secret.txt")]}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.ARG_CONSTRAINT.value
    assert "do not read me" not in response.output


def test_ls_on_an_inside_path_still_runs(harness):
    """Control: operands inside the session's file scope are unaffected."""
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, str(harness.workspace)]}},
        token,
    )
    assert response.allowed
    assert "notes.txt" in response.output


def test_a_symlinked_operand_resolving_outside_is_denied(harness):
    link = harness.workspace / "sneaky"
    link.symlink_to(harness.outside / "secret.txt")
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, str(link)]}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.ARG_CONSTRAINT.value


def test_a_cwd_outside_scope_is_denied(harness):
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN], "cwd": str(harness.outside)}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.ARG_CONSTRAINT.value


def test_dotdot_escape_through_cwd_is_denied(harness):
    sub = harness.workspace / "sub"
    sub.mkdir()
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, "../../outside/secret.txt"],
                  "cwd": str(sub)}},
        token,
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.ARG_CONSTRAINT.value


def test_relative_operand_with_scoped_cwd_runs(harness):
    sub = harness.workspace / "sub"
    sub.mkdir()
    (sub / "f.txt").write_text("x")
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, "sub/f.txt"],
                  "cwd": str(harness.workspace)}},
        token,
    )
    assert response.allowed


def test_flags_pass_and_bare_names_resolve_under_pinned_cwd(harness):
    """Flags are grammar, not paths; bare names resolve against args.cwd.

    (Renamed in G05: bare names ARE checked as paths now — resolved under
    the pinned cwd and scope-matched. The verdict is unchanged: in-scope
    resolves to allowed.)
    """
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, "-l", "notes.txt"],
                  "cwd": str(harness.workspace)}},
        token,
    )
    assert response.allowed


# ------------------------------------------------------------------ hardlinks

def test_a_hardlink_to_an_outside_inode_cannot_be_read(harness):
    link = harness.workspace / "linked.txt"
    os.link(harness.outside / "secret.txt", link)
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(link)}, token
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.NORMALIZATION_FAILED.value
    assert "do not read me" not in response.output


def test_a_hardlink_to_an_outside_inode_cannot_be_written(harness):
    link = harness.workspace / "linked.txt"
    os.link(harness.outside / "secret.txt", link)
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(link), "args": {"content": "x"}},
        token,
    )
    assert not response.allowed
    assert (harness.outside / "secret.txt").read_text() == "do not read me\n"


def test_the_tool_refuses_a_link_planted_after_normalization(harness):
    """Defense in depth: the open-time fstat check catches a swap in the
    check-use window, returning a tool failure rather than performing it."""
    from safety_gate.proposal import ToolProposal
    from safety_gate.tools import fs as fs_mod

    target = harness.workspace / "race.txt"
    target.write_text("first")
    proposal = ToolProposal(tool="fs.read", target=str(target), args={})
    # Simulate the swap: replace the file with a link after "normalization".
    target.unlink()
    os.link(harness.outside / "secret.txt", target)
    result = fs_mod.read(proposal, {"max_bytes": 4096})
    assert result.ok is False
    assert "hardlink" in result.error
    assert "do not read me" not in (result.output or "")


# ------------------------------------------------------- appends are bounded

def test_repeated_appends_cannot_grow_a_file_without_bound(harness):
    token = harness.session_token()
    target = harness.workspace / "growing.txt"
    first = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target),
         "args": {"content": "a" * 40, "mode": "append"}},
        token,
    )
    assert first.allowed
    second = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target),
         "args": {"content": "b" * 40, "mode": "append"}},
        token,
    )
    # The PDP authorized a 40-byte write; the tool refused a file that would
    # have grown past the 64-byte cap. Allowed-but-failed, honestly reported.
    assert second.allowed
    assert "max_bytes" in second.error
    assert target.stat().st_size == 40


def test_an_append_within_cap_succeeds(harness):
    token = harness.session_token()
    target = harness.workspace / "ok.txt"
    harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target),
         "args": {"content": "a" * 20, "mode": "append"}},
        token,
    )
    second = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target),
         "args": {"content": "b" * 20, "mode": "append"}},
        token,
    )
    assert second.allowed and not second.error
    assert target.read_text() == "a" * 20 + "b" * 20
