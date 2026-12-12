from __future__ import annotations

import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from safety_gate.audit import AuditLog
from safety_gate.budgets import SessionBudget
from safety_gate.escalation import EscalationStore
from safety_gate.isolation import TrustedPaths
from safety_gate.keys import ensure_keypair, load_private_key, load_public_key
from safety_gate.pep import PolicyEnforcementPoint
from safety_gate.policy import Policy, TargetMatcher, load_policy
from safety_gate.sandbox import Sandbox, SandboxedExecutor, SandboxUnavailable
from safety_gate.tokens import (
    RevocationList,
    ScopeEntry,
    SpendLedger,
    mint_session_token,
)
from safety_gate.watcher import Watcher

# Binaries that exist on both macOS and Linux, resolved to canonical paths at
# import: on merged-/usr Linux /bin is a symlink to /usr/bin, and the product
# resolves before matching — so the constants must already be resolved, or
# the policy (exact match) and the normalized proposal disagree. Found in G01,
# the first Linux run of this suite.
ALLOWED_BIN = str(Path("/bin/ls").resolve())
DENIED_BIN = str(Path("/bin/cat").resolve())
SHELL_BIN = str(Path("/bin/sh").resolve())
DATE_BIN = str(Path("/bin/date").resolve())
CAT_BIN = str(Path("/bin/cat").resolve())
WC_BIN = str(Path("/usr/bin/wc").resolve())


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    ws = (tmp_path / "workspace").resolve()
    ws.mkdir()
    (ws / "notes.txt").write_text("hello from the workspace\n")
    return ws


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    """A directory no rule mentions — the 'should never be reachable' side."""
    out = (tmp_path / "outside").resolve()
    out.mkdir()
    (out / "secret.txt").write_text("do not read me\n")
    return out


@pytest.fixture
def policy_path(tmp_path: Path, workspace: Path) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(
        textwrap.dedent(
            f"""
            version: 1
            defaults:
              session_ttl_seconds: 900
              escalation_ttl_seconds: 300
            rules:
              - id: read-workspace
                tool: fs.read
                target:
                  under: ["{workspace}"]
                args:
                  max_bytes: 4096
              - id: write-workspace
                tool: fs.write
                target:
                  under: ["{workspace}"]
                args:
                  max_bytes: 64
              - id: list-only
                tool: shell.exec
                target:
                  exact: ["{ALLOWED_BIN}"]
                args:
                  max_argv: 4
                  timeout_seconds: 5
            """
        ).strip()
    )
    return path


@pytest.fixture(scope="session")
def sandbox_backend():
    """One verified backend for the whole run.

    Session-scoped because verify() spawns a real sandboxed child; paying that
    per test would dominate the suite. The spec is still rebuilt per policy.
    """
    from safety_gate.sandbox import detect_backend

    try:
        backend = detect_backend()
        backend.verify()
    except SandboxUnavailable as exc:
        pytest.skip(f"no working sandbox on this platform: {exc}")
    return backend


@dataclass
class Harness:
    gate: PolicyEnforcementPoint
    watcher: Watcher
    policy: Policy
    private_key: Any
    audit: AuditLog
    escalations: EscalationStore
    spend: SpendLedger
    revocations: RevocationList
    workspace: Path
    outside: Path
    state: Path
    key_dir: Path
    policy_path: Path

    def submit(self, proposal: Any, token: str, context: str = "text", **kw: Any):
        """Go through the Watcher, the way the live path does."""
        return self.watcher.submit(proposal, token, context=context, **kw)

    def session_token(self, scopes: list[ScopeEntry] | None = None, **kw: Any) -> str:
        if scopes is None:
            scopes = [
                ScopeEntry("fs.read", TargetMatcher(under=(self.workspace,))),
                ScopeEntry("fs.write", TargetMatcher(under=(self.workspace,))),
                ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({ALLOWED_BIN}))),
            ]
        token, _ = mint_session_token(self.policy, scopes, self.private_key, **kw)
        return token


class StubSandbox:
    """A sandbox-shaped object that confines NOTHING.

    For dispatch-path tests (fuzz totality, fault injection) that must run
    hundreds of dispatches without spawning a backend per call. NEVER a
    stand-in for a confinement test — anything asserting the OS refused
    must use the real `harness` fixture, and this class exists so those
    two needs stop sharing one expensive fixture.
    """

    name = "stub"

    def for_action(self, proposal, clamp_to=None):
        return self


class StubExecutor:
    """A tool that returns what it is told and records every run."""

    def __init__(self, result):
        self.sandbox = StubSandbox()
        self.result = result
        self.ran: list = []

    def run(self, proposal, obligations, sandbox=None):
        self.ran.append(proposal)
        return self.result


def make_stub_gate(tmp_path: Path, policy_path: Path, workspace: Path, *,
                   budget=None, revocations="real", output="stubbed"):
    """A real gate (policy, keys, audit, ledger, revocations) with a stub
    tool: authorization is genuine, execution is scripted, nothing spawns.
    `revocations` may be "real" (empty list), None, or a fake object with a
    `revoked(session_id, jti)` method."""
    from safety_gate.tools import ToolResult

    key_dir = tmp_path / "keys"
    state = tmp_path / "state"
    ensure_keypair(key_dir)
    policy = load_policy(policy_path)
    stub = StubExecutor(ToolResult(ok=True, output=output, summary={}))
    gate = PolicyEnforcementPoint(
        policy=policy,
        public_key=load_public_key(key_dir),
        audit_log=AuditLog(state / "audit.log"),
        spend_ledger=SpendLedger(state / "spent-grants"),
        escalations=EscalationStore(state / "escalations"),
        executor=stub,
        revocations=(RevocationList(state / "revoked-grants")
                     if revocations == "real" else revocations),
        budget=budget,
        trusted=TrustedPaths(key_dir, state, policy_path),
    )
    token, _ = mint_session_token(
        policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(workspace,))),
         ScopeEntry("fs.write", TargetMatcher(under=(workspace,))),
         ScopeEntry("shell.exec",
                    TargetMatcher(exact=frozenset({ALLOWED_BIN})))],
        load_private_key(key_dir),
    )
    from types import SimpleNamespace

    return SimpleNamespace(gate=gate, token=token, state=state, stub=stub,
                           workspace=workspace, key_dir=key_dir,
                           policy_path=policy_path)


@pytest.fixture
def stub_gate(tmp_path: Path, policy_path: Path, workspace: Path):
    """Sandbox-free dispatch: fast, deterministic, never skips. See
    StubSandbox for what it must NOT be used to prove."""
    return make_stub_gate(tmp_path, policy_path, workspace)


@pytest.fixture
def harness(tmp_path: Path, policy_path: Path, workspace: Path, outside: Path,
            sandbox_backend) -> Harness:
    key_dir = tmp_path / "keys"
    state = tmp_path / "state"
    ensure_keypair(key_dir)

    policy = load_policy(policy_path)
    audit = AuditLog(state / "audit.log")
    escalations = EscalationStore(state / "escalations")
    spend = SpendLedger(state / "spent-grants")

    from safety_gate.isolation import policy_roots
    from safety_gate.sandbox import (
        SandboxSpec,
        default_runtime_paths,
        package_path_entry,
    )

    # The harness mirrors from_paths exactly: same trusted set, same denies.
    # Every sandboxed test action therefore runs under the production
    # isolation posture (including the macOS trusted-state read-denies),
    # which is what makes the suite a regression net for G02 rather than a
    # parallel arrangement that merely resembles it.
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
        # The gate gets the public key only. If a test could hand it the
        # private key, the test would not be testing the real arrangement.
        public_key=load_public_key(key_dir),
        audit_log=audit,
        spend_ledger=spend,
        escalations=escalations,
        revocations=RevocationList(state / "revoked-grants"),
        budget=SessionBudget(state / "session-budget"),
        trusted=trusted,
    )
    return Harness(
        gate=gate,
        # No interpreter by default: the jailbreak lane is unwired, which the
        # PEP records as not_consulted. Tests that want a lane set
        # `harness.watcher.interpreter`.
        watcher=Watcher(gate),
        policy=policy,
        private_key=load_private_key(key_dir),
        audit=audit,
        escalations=escalations,
        spend=spend,
        revocations=RevocationList(state / "revoked-grants"),
        workspace=workspace,
        outside=outside,
        state=state,
        key_dir=key_dir,
        policy_path=policy_path,
    )
