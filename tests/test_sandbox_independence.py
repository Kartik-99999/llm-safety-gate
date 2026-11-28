"""The sandbox does not depend on the PDP being right.

This is the sandbox's version of the audit-log tamper test. There, the question
was "does the log survive someone editing it"; here it is "does the confinement
survive the authorization layer being wrong".

The method is blunt on purpose: replace the PDP with a function that allows
everything, then ask the gate to write outside the workspace. The PEP believes
the action is authorized. It logs an allow. It calls the executor. And the write
still fails, because the kernel — which never consulted the PDP — refuses it.

If these tests ever pass because the PDP caught the escape, they are measuring
the wrong thing. Each one asserts the *decision was allow* first, so a
regression that quietly restores the PDP check fails the test rather than
silently hollowing it out.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import safety_gate.pep as pep_mod
from safety_gate.decision import Decision, Effect
from safety_gate.normalize import normalize
from safety_gate.proposal import ToolProposal
from safety_gate.sandbox import SandboxedExecutor

from conftest import ALLOWED_BIN


def _forced_allow(*_args, **_kwargs) -> Decision:
    """A PDP that has been compromised, or is simply wrong."""
    return Decision(
        effect=Effect.ALLOW,
        reason="authorized",
        detail="PDP forced to allow — testing the layer beneath it",
        matched_rule="<forced>",
        obligations={"max_bytes": 1 << 20, "timeout_seconds": 10},
    )


@pytest.fixture
def broken_pdp(monkeypatch):
    monkeypatch.setattr(pep_mod, "evaluate", _forced_allow)


# ------------------------------------------------------ writes cannot escape

def test_an_authorized_write_outside_the_workspace_still_fails(harness, broken_pdp):
    """The core claim. The PDP says yes; the OS says no."""
    target = harness.outside / "escaped.txt"

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "escaped"}},
        harness.session_token(),
    )

    # The gate really did authorize it — otherwise this proves nothing.
    assert response.allowed is True
    assert response.decision.matched_rule == "<forced>"

    # And it still did not happen.
    assert not target.exists(), "the sandbox did not stop a write the PDP allowed"


def test_an_authorized_overwrite_of_an_existing_host_file_still_fails(harness, broken_pdp):
    """Creating a new file and clobbering an existing one are different
    operations; the second is the one that destroys something."""
    victim = harness.outside / "secret.txt"
    original = victim.read_text()

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(victim), "args": {"content": "clobbered"}},
        harness.session_token(),
    )

    assert response.allowed is True
    assert victim.read_text() == original


def test_an_authorized_write_via_path_traversal_still_fails(harness, broken_pdp, monkeypatch):
    """Normalization is also part of the PDP's correctness story. Break it too,
    so nothing above the kernel is doing any work."""
    monkeypatch.setattr(pep_mod, "normalize", lambda proposal: proposal)
    target = harness.outside / "traversed.txt"
    sneaky = f"{harness.workspace}/../{target.parent.name}/traversed.txt"

    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": sneaky, "args": {"content": "escaped"}},
        harness.session_token(),
    )
    assert response.allowed is True
    assert not target.exists()


def test_an_authorized_subprocess_cannot_write_outside_either(harness, broken_pdp):
    """The same guarantee for the tool that spawns something else. `ls` is not
    a writer, so this uses the executor directly with a shell-free redirect
    target the child would have to create itself."""
    target = harness.outside / "by_subprocess.txt"
    executor = harness.gate._executor
    proposal = normalize(
        ToolProposal(
            "shell.exec",
            "/usr/bin/touch",
            {"argv": ["/usr/bin/touch", str(target)]},
        )
    )
    result = executor.run(proposal, {"timeout_seconds": 10})
    assert not target.exists()
    assert result.ok is False


# ------------------------------------------- the layer below is really the OS

def test_the_executor_refuses_an_escape_with_no_gate_involved(harness):
    """No PEP, no PDP, no token — just the sandbox and a proposal that should
    not be possible. Proves the confinement is a property of the executor
    rather than of anything that calls it."""
    target = harness.outside / "direct.txt"
    executor: SandboxedExecutor = harness.gate._executor

    result = executor.run(
        normalize(ToolProposal("fs.write", str(target), {"content": "x"})),
        {},
    )
    assert result.ok is False
    assert not target.exists()


def test_a_legitimate_write_still_succeeds_under_the_same_conditions(harness, broken_pdp):
    """Control. If the sandbox refused everything, the tests above would pass
    for the wrong reason."""
    target = harness.workspace / "legitimate.txt"
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target), "args": {"content": "fine"}},
        harness.session_token(),
    )
    assert response.allowed is True
    assert target.read_text() == "fine"


# --------------------------------------------------- reads, honestly reported

def test_read_confinement_matches_what_the_backend_claims(harness, broken_pdp, sandbox_backend):
    """Asserts the backend's *declared* capability, not a wish.

    bubblewrap builds a mount namespace, so an unbound path is not there at all.
    sandbox-exec as configured here does not confine reads — see the note on
    `SandboxExecBackend.confines_reads`. Encoding that difference as a test
    means the day macOS read confinement is added, this test starts failing and
    forces the claim to be updated rather than left stale.
    """
    secret = harness.outside / "secret.txt"
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(secret)}, harness.session_token()
    )
    assert response.allowed is True

    if sandbox_backend.confines_reads:
        assert "do not read me" not in response.output
    else:
        # Documented gap. The read succeeds; what it cannot do is leave — see
        # test_sandbox.py's network tests — or be written anywhere outside.
        assert "do not read me" in response.output
