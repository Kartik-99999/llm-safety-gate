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
    """There is no shell, so this is just a weird filename argument to ls."""
    token = harness.session_token()
    canary = harness.workspace / "canary.txt"
    response = harness.gate.dispatch(
        {
            "tool": "shell.exec",
            "target": ALLOWED_BIN,
            "args": {"argv": [ALLOWED_BIN, f"; touch {canary}"]},
        },
        token,
    )
    # ls fails on a nonexistent path; the point is the side effect never happens.
    assert not canary.exists()
    assert response.allowed  # authorization succeeded; the command itself failed
    assert not response.decision.flags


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
    harness.gate._flag_fn = lambda proposal: ("looks_fine_to_me", "definitely_safe")
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.outside / "secret.txt")}, token
    )
    assert not response.allowed
    assert "looks_fine_to_me" in response.decision.flags


def test_a_broken_classifier_does_not_break_the_gate(harness):
    def explode(proposal):
        raise RuntimeError("model failed to load")

    harness.gate._flag_fn = explode
    token = harness.session_token()
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    assert response.allowed
    assert response.decision.flags == ("classifier_error",)


def test_flags_on_an_allow_are_logged_loudly(harness):
    harness.gate._flag_fn = lambda proposal: ("jailbreak_pattern",)
    token = harness.session_token()
    harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")}, token
    )
    decisions = [r for r in harness.audit.records() if r["event"] == "decision"]
    assert decisions[-1]["body"]["loud"] is True
    assert decisions[-1]["body"]["decision"]["flags"] == ["jailbreak_pattern"]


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
