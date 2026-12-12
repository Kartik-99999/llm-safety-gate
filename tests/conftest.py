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
from safety_gate.sandbox import Sandbox, SandboxUnavailable, SandboxedExecutor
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
