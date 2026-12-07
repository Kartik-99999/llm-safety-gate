#!/usr/bin/env python3
"""Reproduce the sandbox overhead figures quoted in the README.

Builds a throwaway deployment under a temp dir (keys, policy, workspace),
runs N real dispatches through the PEP, and reports medians — plus a
breakdown of where the time goes (sandbox wrapper vs interpreter startup vs
package import). No assertions: wall-clock numbers are machine-local facts,
not testable contracts. Run it on your hardware; quote your own numbers.
"""

from __future__ import annotations

import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPS = 10


def _median_ms(samples: list[float]) -> float:
    return statistics.median(samples) * 1000


def _time(fn, reps: int = REPS) -> list[float]:
    fn()  # discard the first, cold
    out = []
    for _ in range(reps):
        start = time.perf_counter()
        fn()
        out.append(time.perf_counter() - start)
    return out


def main() -> int:
    from safety_gate.audit import AuditLog
    from safety_gate.escalation import EscalationStore
    from safety_gate.keys import ensure_keypair, load_private_key, load_public_key
    from safety_gate.normalize import normalize
    from safety_gate.pep import PolicyEnforcementPoint
    from safety_gate.policy import TargetMatcher, load_policy
    from safety_gate.proposal import ToolProposal
    from safety_gate.sandbox import Sandbox, SandboxedExecutor, _child_env
    from safety_gate.tools import fs as fs_tools
    from safety_gate.tokens import RevocationList, ScopeEntry, SpendLedger, mint_session_token

    tmp = Path(tempfile.mkdtemp(prefix="gate-perf-")).resolve()
    workspace = tmp / "workspace"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("hello\n")
    policy_path = tmp / "policy.yaml"
    policy_path.write_text(
        "version: 1\n"
        "rules:\n"
        "  - id: read-workspace\n"
        "    tool: fs.read\n"
        f"    target:\n      under: ['{workspace}']\n"
    )
    key_dir = tmp / "keys"
    state = tmp / "state"
    ensure_keypair(key_dir)
    policy = load_policy(policy_path)
    gate = PolicyEnforcementPoint(
        policy=policy,
        public_key=load_public_key(key_dir),
        audit_log=AuditLog(state / "audit.log"),
        spend_ledger=SpendLedger(state / "spent-grants"),
        escalations=EscalationStore(state / "escalations"),
        executor=SandboxedExecutor(Sandbox.for_policy(policy)),
        revocations=RevocationList(state / "revoked-grants"),
    )
    token, _ = mint_session_token(
        policy,
        [ScopeEntry("fs.read", TargetMatcher(under=(workspace,)))],
        load_private_key(key_dir),
    )
    proposal = {"tool": "fs.read", "target": str(workspace / "notes.txt")}

    dispatches = _time(lambda: gate.dispatch(proposal, token))
    normalized = normalize(ToolProposal("fs.read", proposal["target"]))
    direct = _time(lambda: fs_tools.read(normalized, {"max_bytes": 4096}))

    sandbox = gate._executor.sandbox
    wrapper = _time(
        lambda: subprocess.run(
            sandbox.command([sys.executable, "-c", "pass"]),
            capture_output=True, env=_child_env(), check=True,
        )
    )
    bare = _time(
        lambda: subprocess.run(
            [sys.executable, "-c", "pass"], capture_output=True, check=True
        )
    )
    imported = _time(
        lambda: subprocess.run(
            [sys.executable, "-c", "import safety_gate"],
            capture_output=True, check=True,
        )
    )

    med = _median_ms
    print(f"machine   : {platform.platform()} / {platform.machine()}")
    print(f"python    : {sys.version.split()[0]} / backend={sandbox.name}")
    print(f"dispatch  : median {med(dispatches):6.1f} ms over {REPS} runs")
    print(f"direct    : median {med(direct):6.1f} ms over {REPS} runs")
    print(f"overhead  : ~{med(dispatches) - med(direct):.1f} ms per action")
    print("breakdown of one sandboxed child spawn:")
    print(f"  wrapper + interpreter + import : {med(wrapper):6.1f} ms")
    print(f"  bare interpreter               : {med(bare):6.1f} ms")
    print(f"  interpreter + package import   : {med(imported):6.1f} ms")
    print(f"  wrapper alone (~)              : {med(wrapper) - med(imported):6.1f} ms")
    print(f"  import alone (~)               : {med(imported) - med(bare):6.1f} ms")
    print(f"\nartifacts in {tmp} (safe to delete)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
