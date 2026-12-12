"""Capability-bound sandboxing (G03).

Two claims, tested separately:

* Per-action confinement: what the child can reach derives from the
  session's grant plus the action's own target/operands — not from the
  deployment-wide policy. A session granted /a must not reach policy-allowed
  /b even when the PDP is forced to allow.
* Execution integrity: the child always runs the shipped entry point. The
  runner's cwd is routinely agent-writable, so anything resolved through it
  (notably sys.path[0]) is an injection vector, closed with `-P`.

macOS read confinement (the narrowed SBPL profile) is pinned by `verify()`'s
`read_outside` check — flipped to required when `confines_reads` became True
— plus the per-action tests below, which fail under the old broad profile.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import safety_gate.pep as pep_mod
from safety_gate.audit import AuditLog
from safety_gate.decision import Decision, Effect
from safety_gate.escalation import EscalationStore
from safety_gate.isolation import TrustedPaths, policy_roots
from safety_gate.keys import ensure_keypair, load_private_key, load_public_key
from safety_gate.pep import PolicyEnforcementPoint
from safety_gate.policy import TargetMatcher, load_policy
from safety_gate.sandbox import (
    Sandbox,
    SandboxSpec,
    SandboxedExecutor,
    default_runtime_paths,
    package_path_entry,
)
from safety_gate.tokens import (
    RevocationList,
    ScopeEntry,
    SpendLedger,
    mint_session_token,
)

from conftest import ALLOWED_BIN, DENIED_BIN


@dataclass
class SplitGrant:
    """A gate whose policy is wider than the session: policy grants two
    directories and two binaries; the session holds one of each. Anything the
    session reaches outside its half is confinement the per-action spec owes
    and the standing spec would have granted — the discriminator between the
    G03 mechanism and its predecessor."""

    gate: PolicyEnforcementPoint
    policy: Any
    private_key: Any
    granted_dir: Path
    ungranted_dir: Path

    def session_token(self) -> str:
        scopes = [
            ScopeEntry("fs.read", TargetMatcher(under=(self.granted_dir,))),
            ScopeEntry("fs.write", TargetMatcher(under=(self.granted_dir,))),
            ScopeEntry("shell.exec",
                       TargetMatcher(exact=frozenset({ALLOWED_BIN}))),
        ]
        token, _ = mint_session_token(self.policy, scopes, self.private_key)
        return token


@pytest.fixture
def split_grant(tmp_path: Path, sandbox_backend) -> SplitGrant:
    granted = (tmp_path / "granted").resolve()
    ungranted = (tmp_path / "ungranted").resolve()
    granted.mkdir()
    ungranted.mkdir()
    (granted / "mine.txt").write_text("session file\n")
    (ungranted / "theirs.txt").write_text("must stay unread\n")

    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        textwrap.dedent(
            f"""\
            version: 1
            defaults:
              session_ttl_seconds: 900
              escalation_ttl_seconds: 300
            rules:
              - id: read-both
                tool: fs.read
                target:
                  under: ["{granted}", "{ungranted}"]
                args:
                  max_bytes: 4096
              - id: write-both
                tool: fs.write
                target:
                  under: ["{granted}", "{ungranted}"]
                args:
                  max_bytes: 4096
              - id: bins
                tool: shell.exec
                target:
                  exact: ["{ALLOWED_BIN}", "{DENIED_BIN}"]
                args:
                  max_argv: 8
                  timeout_seconds: 10
            """
        ).strip()
    )
    key_dir = tmp_path / "keys"
    state = tmp_path / "state"
    ensure_keypair(key_dir)
    policy = load_policy(policy_path)
    trusted = TrustedPaths(key_dir, state, policy_path)
    sandbox = Sandbox(
        sandbox_backend,
        SandboxSpec(
            writable=policy_roots(policy, "fs.write"),
            readable=policy_roots(policy, "fs.read"),
            runtime=(
                *default_runtime_paths(),
                *package_path_entry(),
                *policy_roots(policy, "shell.exec"),
            ),
            denied=trusted.sealed,
        ),
        trusted,
    )
    gate = PolicyEnforcementPoint(
        policy=policy,
        executor=SandboxedExecutor(sandbox),
        public_key=load_public_key(key_dir),
        audit_log=AuditLog(state / "audit.log"),
        spend_ledger=SpendLedger(state / "spent-grants"),
        escalations=EscalationStore(state / "escalations"),
        revocations=RevocationList(state / "revoked-grants"),
        trusted=trusted,
    )
    return SplitGrant(
        gate=gate,
        policy=policy,
        private_key=load_private_key(key_dir),
        granted_dir=granted,
        ungranted_dir=ungranted,
    )


def _forced_allow(*_args, **_kwargs) -> Decision:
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


def test_a_session_cannot_reach_policy_allowed_but_ungranted_paths(
    split_grant: SplitGrant, broken_pdp,
):
    """Policy allows both dirs; the session holds one. The PDP is forced to
    allow, so only the per-action spec stands between the read and the file.
    Under the old standing spec this read SUCCEEDS on both backends (the root
    is bound/allowed policy-wide); under per-action specs it fails on both
    (Linux: unbound; macOS: not allowlisted). Failing here means the
    narrowing regressed to deployment-wide confinement."""
    response = split_grant.gate.dispatch(
        {"tool": "fs.read",
         "target": str(split_grant.ungranted_dir / "theirs.txt")},
        split_grant.session_token(),
    )
    assert response.allowed  # else this proves nothing (PDP caught it)
    assert "must stay unread" not in response.output
    assert response.error, "a refused read must say why"


def test_a_session_cannot_execute_an_ungranted_but_policy_allowed_binary(
    split_grant: SplitGrant, broken_pdp,
):
    """Same split for execution: policy allowlists ls and cat; the session
    holds ls. A forced cat of the session's own file must fail — on Linux
    the binary is unbound, on macOS the exec is not allowlisted — while ls
    of the same file works (control below asserts the positive)."""
    target = split_grant.granted_dir / "mine.txt"
    response = split_grant.gate.dispatch(
        {"tool": "shell.exec", "target": DENIED_BIN,
         "args": {"argv": [DENIED_BIN, str(target)]}},
        split_grant.session_token(),
    )
    assert response.allowed  # else this proves nothing (PDP caught it)
    assert "session file" not in response.output


def test_granted_paths_and_binaries_still_work(split_grant: SplitGrant):
    """Positive control for the two tests above: the same session reads its
    own file and runs its own binary. If the narrowing broke legitimate use,
    it shows here, not as a mysterious green on the negatives."""
    read = split_grant.gate.dispatch(
        {"tool": "fs.read",
         "target": str(split_grant.granted_dir / "mine.txt")},
        split_grant.session_token(),
    )
    assert read.allowed and "session file" in read.output
    ran = split_grant.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, str(split_grant.granted_dir)]}},
        split_grant.session_token(),
    )
    assert ran.allowed and "mine.txt" in ran.output


def test_action_on_a_scope_root_itself_binds_the_root(harness):
    """The clamp edge: `ls` of the granted dir derives the dir's PARENT
    (which may cover the disk, even trusted state). Clamp binds the granted
    root instead — the action works, and nothing above the grant is bound."""
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, str(harness.workspace)]}},
        harness.session_token(),
    )
    assert response.allowed
    assert "notes.txt" in response.output


# ------------------------------------------------- profile shape (pure units)
#
# `SandboxExecBackend.profile` is pure string building, so these run
# everywhere with no backend — they pin the narrowed shape while `verify()`
# proves the composed profile on each machine.

def _profile_for(tmp_path: Path) -> str:
    from safety_gate.sandbox import SandboxExecBackend, SandboxSpec

    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    binary = tmp_path / "bin" / "tool"
    binary.parent.mkdir(exist_ok=True)
    binary.write_text("pretend binary\n")
    spec = SandboxSpec(
        writable=(ws.resolve(),),
        readable=(binary.resolve(),),
        runtime=(),
        denied=(),
    )
    return SandboxExecBackend("/usr/bin/sandbox-exec").profile(spec)


def test_profile_has_no_broad_read_or_exec_allow(tmp_path: Path):
    profile = _profile_for(tmp_path)
    assert "(allow file-read*)" not in profile
    assert "(allow process-exec)" not in profile
    # The literal-"/" anchor that makes narrowed reads possible at all.
    assert '(allow file-read-data (literal "/"))' in profile
    assert '(allow file-read-metadata (literal "/"))' in profile


def test_profile_allows_action_trees_and_binary(tmp_path: Path):
    profile = _profile_for(tmp_path)
    ws = str((tmp_path / "ws").resolve())
    binary = str((tmp_path / "bin" / "tool").resolve())
    # Writable roots get read AND write (read-after-write must work).
    assert f'(allow file-read* (subpath "{ws}"))' in profile
    assert f'(allow file-write* (subpath "{ws}"))' in profile
    # Exact files get literal read plus literal exec — the only execs.
    assert f'(allow file-read* (literal "{binary}"))' in profile
    assert f'(allow process-exec (literal "{binary}"))' in profile


def test_profile_covers_the_interpreter_chain(tmp_path: Path):
    """sandbox-exec gates even the first exec, so the profile must allow the
    interpreter's whole resolution chain plus the framework re-exec subtree.
    Computed here from independent interrogation of this interpreter, not by
    calling the builder under test."""
    import sys

    from safety_gate.isolation import resolve_path

    profile = _profile_for(tmp_path)
    base = resolve_path(sys.base_prefix)
    assert f"(allow process-exec (subpath \"{base}\"))" in profile
    final = resolve_path(sys.executable)
    assert f'(allow process-exec (literal "{final}"))' in profile


def test_profile_emits_metadata_for_ancestors(tmp_path: Path):
    profile = _profile_for(tmp_path)
    parent = (tmp_path / "ws").resolve().parent
    assert f'(allow file-read-metadata (literal "{parent}"))' in profile
    # ...but never data allows on ancestors: traversal works, listing does
    # not (probed). The only data literals are "/" and exact files.
    assert f'(allow file-read-data (literal "{parent}"))' not in profile


def test_link_forms_follow_chains_and_stop_on_loops(tmp_path: Path):
    import os

    from safety_gate.sandbox import _link_forms

    real = tmp_path / "real"
    real.write_text("x\n")
    mid = tmp_path / "mid"
    outer = tmp_path / "outer"
    os.symlink(real, mid)
    os.symlink(mid, outer)
    forms = _link_forms(outer)
    # Parent-resolved forms of each link, outermost first.
    assert forms[0] == outer.resolve().parent / "outer"
    assert forms[1] == outer.resolve().parent / "mid"
    assert len(forms) == 2

    a = tmp_path / "a"
    b = tmp_path / "b"
    os.symlink(b, a)
    os.symlink(a, b)
    assert len(_link_forms(a)) == 2  # terminates: seen-set, not luck


def test_shell_operand_through_a_symlinked_dir_works(harness):
    """Operands name raw paths: `ls ws/link/file` must traverse the link.
    On macOS that traversal needs a readlink literal (the narrowed profile
    allows resolved trees only); without `spec.links` this fails loudly.
    On Linux traversal is ungated and this passes either way."""
    import os

    real = harness.workspace / "real"
    real.mkdir(exist_ok=True)
    (real / "f.txt").write_text("x\n")
    link = harness.workspace / "link"
    if not link.is_symlink():
        os.symlink(real, link)
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, str(link / "f.txt")]}},
        harness.session_token(),
    )
    assert response.allowed
    assert "f.txt" in response.output


def test_workspace_shadow_package_cannot_hijack_the_runner(harness, monkeypatch):
    """A `safety_gate/` package planted in the runner's cwd must not shadow
    the real entry point. Without `-P`, `python -m` resolves `safety_gate`
    through sys.path[0] (the cwd) first, and agent-controlled bytes run as
    the child — demonstrated pre-fix by `SHADOW-RAN-INSTEAD` printing from a
    workspace shadow on macOS. Fails on both backends without the flag: on
    macOS the cwd is readable, on Linux the workspace is bound."""
    shadow = harness.workspace / "safety_gate"
    shadow.mkdir()
    (shadow / "__init__.py").write_text(
        'raise SystemExit("SHADOW-HIJACK")\n'
    )
    (shadow / "sandbox_runner.py").write_text(
        'raise SystemExit("SHADOW-HIJACK")\n'
    )
    monkeypatch.chdir(harness.workspace)
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
    )
    assert response.allowed
    assert "hello from the workspace" in response.output
    assert "SHADOW-HIJACK" not in (response.output + response.error)
