"""Control-plane isolation (G02): trusted state versus untrusted execution.

What is pinned here, and why each pin matters:

* Overlap refusal is deterministic: `Sandbox.for_policy` checks the whole
  spec *before* backend detection, so these tests need no sandbox and run
  identically on every platform — including one with no backend at all.
* Load-time permission checks: creation-time modes without load-time checks
  are a comment, not a control.
* The import graph: the agent and the sandboxed child must not be able to
  reach key material, minting, or log writes by construction, so a refactor
  cannot quietly rewire the trust domains.
* Live negative controls: with the PDP forced to allow, the OS must still
  refuse a read of the signing key and a write to the audit log — on Linux by
  absence (never bound), on macOS by explicit deny rule. If these ever pass
  because the PDP caught the escape, they prove nothing, so each asserts the
  decision was allow first (same discipline as test_sandbox_independence).
"""

from __future__ import annotations

import ast
import json
import os
import stat
from pathlib import Path

import pytest

import safety_gate.pep as pep_mod
from safety_gate.cli import main
from safety_gate.decision import Decision, DenyReason, Effect
from safety_gate.escalation import PENDING, EscalationStore
from safety_gate.isolation import (
    IsolationError,
    TrustedPaths,
    check_oneshot_proposal,
    check_policy_roots,
    check_roots,
    ensure_private_dir,
)
from safety_gate.keys import (
    PRIVATE_KEY_NAME,
    ensure_keypair,
    load_private_key,
)
from safety_gate.pep import PolicyEnforcementPoint
from safety_gate.policy import (
    Policy,
    PolicyError,
    Rule,
    TargetMatcher,
    load_policy,
)
from safety_gate.proposal import ToolProposal
from safety_gate.sandbox import Sandbox, SandboxSpec
from safety_gate.tokens import mint_oneshot_token

# ------------------------------------------------------------------ fixtures

@pytest.fixture
def trusted(tmp_path: Path) -> TrustedPaths:
    keys = tmp_path / "gate" / "keys"
    state = tmp_path / "gate" / "state"
    keys.mkdir(parents=True)
    state.mkdir(parents=True)
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("version: 1\n")
    return TrustedPaths(keys, state, policy_file)


def _policy_with(tool: str, *, under: list[str] | None = None,
                 exact: list[str] | None = None) -> Policy:
    rule = Rule(
        id="r",
        tool=tool,
        target=TargetMatcher(
            exact=frozenset(exact or ()),
            under=tuple(Path(u) for u in (under or ())),
        ),
        args={},
    )
    return Policy(version=1, rules=(rule,), session_ttl_seconds=900,
                  escalation_ttl_seconds=300)


# ------------------------------------------------------- overlap: policy roots

def test_policy_read_root_covering_the_key_dir_is_refused(trusted: TrustedPaths):
    policy = _policy_with("fs.read", under=[str(trusted.keys_dir)])
    with pytest.raises(IsolationError, match="signing-key directory"):
        check_policy_roots(trusted, policy)


def test_policy_root_that_is_an_ancestor_of_trusted_state_is_refused(
    trusted: TrustedPaths, tmp_path: Path,
):
    # `under: [/tmp/pytest-...]` covers keys and state alike. A broad root is
    # not a special case — overlap is overlap, in either direction.
    policy = _policy_with("fs.write", under=[str(tmp_path)])
    with pytest.raises(IsolationError):
        check_policy_roots(trusted, policy)


def test_policy_root_inside_the_state_dir_is_refused(trusted: TrustedPaths):
    sub = trusted.state_dir / "escalations"
    sub.mkdir()
    policy = _policy_with("fs.read", under=[str(sub)])
    with pytest.raises(IsolationError, match="gate state directory"):
        check_policy_roots(trusted, policy)


def test_policy_exact_file_inside_trusted_state_is_refused(trusted: TrustedPaths):
    audit_log = trusted.state_dir / "audit.log"
    audit_log.write_text("x\n")
    policy = _policy_with("fs.read", exact=[str(audit_log)])
    with pytest.raises(IsolationError):
        check_policy_roots(trusted, policy)


def test_shell_binary_inside_the_key_dir_is_refused(trusted: TrustedPaths):
    planted = trusted.keys_dir / "ls"
    planted.write_text("pretend binary\n")
    policy = _policy_with("shell.exec", exact=[str(planted)])
    with pytest.raises(IsolationError, match="signing-key directory"):
        check_policy_roots(trusted, policy)


def _policy_only_layout(tmp_path: Path) -> TrustedPaths:
    """Trusted set whose policy file lives in its own dir, so a root can
    cover the policy file *without* covering keys/state. tmp_path itself
    covers everything, which would trip the sealed check first and test the
    wrong refusal."""
    keys = tmp_path / "gate" / "keys"
    state = tmp_path / "gate" / "state"
    conf = tmp_path / "conf"
    keys.mkdir(parents=True)
    state.mkdir(parents=True)
    conf.mkdir()
    policy_file = conf / "policy.yaml"
    policy_file.write_text("version: 1\n")
    return TrustedPaths(keys, state, policy_file)


def test_writable_root_covering_the_policy_file_is_refused(tmp_path: Path):
    trusted = _policy_only_layout(tmp_path)
    conf = trusted.policy_file.parent
    policy = _policy_with("fs.write", under=[str(conf)])
    with pytest.raises(IsolationError, match="policy file"):
        check_policy_roots(trusted, policy)


def test_writable_root_equal_to_the_policy_parent_is_refused(tmp_path: Path):
    # The parent dir contains the file, so rename-replacement is refused here
    # too — there is no separate parent branch to keep in sync (G02 review).
    trusted = _policy_only_layout(tmp_path)
    conf = trusted.policy_file.parent
    with pytest.raises(IsolationError, match="policy file"):
        check_roots(trusted, writable=(conf,))


def test_readable_root_covering_the_policy_file_is_permitted(tmp_path: Path):
    # The ceiling is not secret: reads are permitted on both platforms
    # equally (Linux binds it ro; macOS simply does not deny it). Only
    # writes are refused. If this ever starts raising, the policy-read
    # contract changed — check the isolation.py docstring first.
    trusted = _policy_only_layout(tmp_path)
    check_roots(trusted, readable=(trusted.policy_file.parent,))


def test_sibling_roots_are_permitted(trusted: TrustedPaths, tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    check_policy_roots(trusted, _policy_with("fs.write", under=[str(ws)]))
    check_policy_roots(trusted, _policy_with("fs.read", under=[str(ws)]))


def test_prefix_sibling_is_not_an_overlap(trusted: TrustedPaths, tmp_path: Path):
    # "/gate" vs "/gate-evil": startswith would false-positive; the guard
    # must use path containment, not string prefixes.
    evil = tmp_path / "gate-evil"
    evil.mkdir()
    check_roots(trusted, writable=(evil,), readable=(evil,))


# ------------------------------------------------- for_policy: guard placement

def test_for_policy_refuses_before_backend_detection(
    trusted: TrustedPaths, monkeypatch, tmp_path: Path,
):
    """The overlap error must be deterministic, not environmental: even with
    backend detection broken, an unsafe policy fails with IsolationError."""
    import safety_gate.sandbox as sandbox_mod

    def _no_backend():
        raise AssertionError("detect_backend must not run before the guard")

    monkeypatch.setattr(sandbox_mod, "detect_backend", _no_backend)
    policy = _policy_with("fs.read", under=[str(trusted.keys_dir)])
    with pytest.raises(IsolationError):
        Sandbox.for_policy(policy, verify=False, trusted=trusted)


def test_for_policy_populates_denied_from_trusted(
    trusted: TrustedPaths, tmp_path: Path, sandbox_backend,
):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = _policy_with("fs.read", under=[str(ws)])
    sandbox = Sandbox.for_policy(policy, verify=False, trusted=trusted)
    assert set(sandbox.spec.denied) == set(trusted.sealed)
    assert trusted.policy_file not in sandbox.spec.denied


def test_for_policy_checks_runtime_entries_too(
    trusted: TrustedPaths, tmp_path: Path, monkeypatch,
):
    """A --home under sys.prefix would bind its own keys ro into every child
    via the runtime entries. for_policy checks the whole spec, not just the
    policy roots (the G01 flat-layout note)."""
    import safety_gate.sandbox as sandbox_mod

    monkeypatch.setattr(
        sandbox_mod, "default_runtime_paths", lambda: (tmp_path,)
    )
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = _policy_with("fs.read", under=[str(ws)])
    # tmp_path covers trusted.keys_dir through the *runtime* entries.
    with pytest.raises(IsolationError, match="runtime root"):
        Sandbox.for_policy(policy, verify=False, trusted=trusted)


# ------------------------------------------------------------- for_action
#
# G03 replaced `with_extra_roots` (extend the standing spec) with
# `for_action` (build the minimal per-action spec). The G02 guarantees move
# with it, re-anchored here: the overlap backstop and deny preservation hold
# on the new mechanism, with the same assertions.

def _standing(trusted: TrustedPaths, tmp_path: Path, sandbox_backend) -> Sandbox:
    ws = tmp_path / "workspace"
    ws.mkdir(exist_ok=True)
    return Sandbox(
        sandbox_backend,
        SandboxSpec(writable=(ws,), readable=(), runtime=(),
                    denied=trusted.sealed),
        trusted,
    )


def test_action_roots_covering_trusted_state_are_refused(
    trusted: TrustedPaths, tmp_path: Path, sandbox_backend,
):
    """`for_action` is the backstop behind dispatch's pre-spend refusal: even
    an explicitly unclamped build must fail closed on trusted state."""
    base = _standing(trusted, tmp_path, sandbox_backend)
    key = trusted.keys_dir / PRIVATE_KEY_NAME
    key.write_text("pretend key\n")
    with pytest.raises(IsolationError, match="signing-key directory"):
        base.for_action(
            ToolProposal.from_dict(
                {"tool": "fs.read", "target": str(key), "args": {}}
            ),
            clamp_to=None,
        )
    target = trusted.state_dir / "audit.log"
    target.write_text("x\n")
    with pytest.raises(IsolationError, match="gate state directory"):
        base.for_action(
            ToolProposal.from_dict(
                {"tool": "fs.write", "target": str(target),
                 "args": {"content": "x"}}
            ),
            clamp_to=None,
        )


def test_action_specs_preserve_denies(
    trusted: TrustedPaths, tmp_path: Path, sandbox_backend,
):
    extra = tmp_path / "extra"
    extra.mkdir()
    target = extra / "f.txt"
    target.write_text("x\n")
    base = _standing(trusted, tmp_path, sandbox_backend)
    action = base.for_action(
        ToolProposal.from_dict(
            {"tool": "fs.read", "target": str(target), "args": {}}
        ),
        clamp_to=None,
    )
    assert set(action.spec.denied) == set(trusted.sealed)
    assert action.spec.readable == (extra.resolve(),)
    # Minimal: the standing workspace root is NOT carried over.
    assert (tmp_path / "workspace").resolve() not in action.spec.readable
    # And the standing spec is untouched.
    assert base.spec.readable == ()


def test_clamp_keeps_inside_roots(trusted: TrustedPaths, tmp_path: Path):
    from safety_gate.isolation import clamp_roots

    ws = tmp_path / "workspace"
    ws.mkdir()
    sub = ws / "sub"
    sub.mkdir()
    ceilings = [TargetMatcher(under=(ws.resolve(),))]
    assert clamp_roots((sub.resolve(),), ceilings) == (sub.resolve(),)


def test_clamp_narrows_covering_roots_to_the_ceiling(
    trusted: TrustedPaths, tmp_path: Path,
):
    """An action on a scope root itself derives the root's parent (which may
    cover the disk): clamp binds the granted root, not the named parent."""
    from safety_gate.isolation import clamp_roots

    ws = tmp_path / "workspace"
    ws.mkdir()
    ceilings = [TargetMatcher(under=(ws.resolve(),))]
    assert clamp_roots((tmp_path.resolve(),), ceilings) == (ws.resolve(),)


def test_clamp_drops_roots_outside_the_grant(trusted: TrustedPaths, tmp_path: Path):
    from safety_gate.isolation import clamp_roots

    ws = tmp_path / "workspace"
    other = tmp_path / "other"
    ws.mkdir()
    other.mkdir()
    ceilings = [TargetMatcher(under=(ws.resolve(),))]
    assert clamp_roots((other.resolve(),), ceilings) == ()
    assert clamp_roots((other.resolve(),), []) == ()


# ------------------------------------------------------------- one-shot guard

def test_oneshot_on_the_key_file_is_refused(trusted: TrustedPaths):
    key = trusted.keys_dir / PRIVATE_KEY_NAME
    key.write_text("pretend key\n")
    proposal = ToolProposal.from_dict(
        {"tool": "fs.read", "target": str(key), "args": {}}
    )
    with pytest.raises(IsolationError, match="trusted state"):
        check_oneshot_proposal(trusted, proposal)


def test_oneshot_on_a_state_file_is_refused(trusted: TrustedPaths):
    target = trusted.state_dir / "audit.log"
    target.write_text("x\n")
    proposal = ToolProposal.from_dict(
        {"tool": "fs.write", "target": str(target),
         "args": {"content": "evil"}}
    )
    with pytest.raises(IsolationError, match="trusted state"):
        check_oneshot_proposal(trusted, proposal)


def test_oneshot_shell_with_trusted_cwd_is_refused(
    trusted: TrustedPaths, tmp_path: Path,
):
    proposal = ToolProposal.from_dict(
        {"tool": "shell.exec", "target": "/bin/ls",
         "args": {"argv": ["/bin/ls"], "cwd": str(trusted.state_dir)}}
    )
    with pytest.raises(IsolationError, match="trusted state"):
        check_oneshot_proposal(trusted, proposal)


def test_oneshot_outside_trusted_state_passes(
    trusted: TrustedPaths, tmp_path: Path,
):
    target = tmp_path / "outside" / "s.txt"
    target.parent.mkdir()
    target.write_text("x\n")
    proposal = ToolProposal.from_dict(
        {"tool": "fs.read", "target": str(target), "args": {}}
    )
    check_oneshot_proposal(trusted, proposal)  # must not raise


# --------------------------------------------------------------- init layout

def test_init_refuses_a_workspace_covering_the_keys(tmp_path: Path, capsys):
    home = tmp_path / "gate"
    # Workspace == home's parent: covers keys and state.
    rc = main(["--home", str(home), "--policy", str(tmp_path / "p.yaml"),
               "init", "--workspace", str(tmp_path)])
    assert rc == 1
    assert "refusing to init" in capsys.readouterr().err
    # And nothing was written: the check runs before any mkdir.
    assert not home.exists()


def test_init_refuses_a_workspace_inside_the_state_dir(
    tmp_path: Path, capsys,
):
    home = tmp_path / "gate"
    rc = main(["--home", str(home), "--policy", str(tmp_path / "p.yaml"),
               "init", "--workspace", str(home / "state" / "ws")])
    assert rc == 1
    assert "refusing to init" in capsys.readouterr().err


def test_init_refuses_a_policy_file_inside_the_workspace(
    tmp_path: Path, capsys,
):
    home = tmp_path / "gate"
    ws = tmp_path / "workspace"
    ws.mkdir()
    rc = main(["--home", str(home), "--policy", str(ws / "policy.yaml"),
               "init", "--workspace", str(ws)])
    assert rc == 1
    assert "policy file" in capsys.readouterr().err


def test_init_succeeds_on_a_clean_layout(tmp_path: Path):
    home = tmp_path / "gate"
    rc = main(["--home", str(home), "--policy", str(tmp_path / "p.yaml"),
               "init", "--workspace", str(tmp_path / "workspace")])
    assert rc == 0
    assert stat.S_IMODE((home / "state").stat().st_mode) == 0o700


def test_init_refuses_a_policy_covering_trusted_state(
    tmp_path: Path, capsys,
):
    # Pre-existing policy (kept via no --force) whose roots cover the keys:
    # init fails fast instead of writing a deployment that cannot start.
    home = tmp_path / "gate"
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "version: 1\n"
        "defaults:\n"
        "  session_ttl_seconds: 900\n"
        "  escalation_ttl_seconds: 300\n"
        "rules:\n"
        "  - id: bad\n"
        "    tool: fs.read\n"
        f"    target:\n      under: ['{home / 'keys'}']\n"
        "    args:\n"
        "      max_bytes: 10\n"
    )
    rc = main(["--home", str(home), "--policy", str(policy),
               "init", "--workspace", str(ws)])
    assert rc == 1
    assert "covers trusted state" in capsys.readouterr().err


# --------------------------------------------------- load-time permissions

def test_private_key_load_refuses_group_readable(tmp_path: Path):
    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    os.chmod(key_dir / PRIVATE_KEY_NAME, 0o640)
    with pytest.raises(IsolationError, match="may already be copied"):
        load_private_key(key_dir)


def test_private_key_load_refuses_world_readable(tmp_path: Path):
    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    os.chmod(key_dir / PRIVATE_KEY_NAME, 0o644)
    with pytest.raises(IsolationError, match="rotate|compromised"):
        load_private_key(key_dir)


def test_private_key_load_accepts_owner_only(tmp_path: Path):
    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    assert load_private_key(key_dir) is not None


def test_policy_load_refuses_group_writable(tmp_path: Path):
    path = tmp_path / "p.yaml"
    path.write_text("version: 1\nrules: []\n")
    os.chmod(path, 0o664)
    with pytest.raises(PolicyError, match="group/other-writable"):
        load_policy(path)


def test_policy_load_refuses_world_writable(tmp_path: Path):
    path = tmp_path / "p.yaml"
    path.write_text("version: 1\nrules: []\n")
    os.chmod(path, 0o666)
    with pytest.raises(PolicyError, match="group/other-writable"):
        load_policy(path)


def test_ensure_private_dir_creates_and_repairs(tmp_path: Path):
    fresh = tmp_path / "a" / "b"
    ensure_private_dir(fresh)
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o700
    os.chmod(fresh, 0o755)
    ensure_private_dir(fresh)
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o700


def test_from_paths_repairs_a_loosened_state_dir(tmp_path: Path):
    home = tmp_path / "gate"
    policy = tmp_path / "p.yaml"
    ws = tmp_path / "workspace"
    assert main(["--home", str(home), "--policy", str(policy),
                 "init", "--workspace", str(ws)]) == 0
    os.chmod(home / "state", 0o755)
    PolicyEnforcementPoint.from_paths(policy, home / "keys", home / "state")
    assert stat.S_IMODE((home / "state").stat().st_mode) == 0o700


# ------------------------------------------------------------ import graph

def _module_path(modname: str) -> Path:
    """Source file for a module, or raise FileNotFoundError for a name that
    is not a module (a class, a function, the bare package)."""
    import safety_gate

    pkg = Path(safety_gate.__file__).parent
    if modname == "safety_gate.tools":
        return pkg / "tools" / "__init__.py"
    try:
        rel = modname.split(".", 1)[1].replace(".", "/") + ".py"
    except IndexError as exc:
        raise FileNotFoundError(modname) from exc
    path = pkg / rel
    if not path.is_file():
        raise FileNotFoundError(modname)
    return path


def _direct_safety_gate_imports(modname: str) -> set[str]:
    """Names under `safety_gate.` imported directly by one module (AST)."""
    tree = ast.parse(_module_path(modname).read_text())
    found: set[str] = set()
    package = modname.rpartition(".")[0] if "." in modname else modname
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                base = package
                for _ in range(node.level - 1):
                    base = base.rpartition(".")[0]
                prefix = f"{base}.{node.module}" if node.module else base
            elif node.module and node.module.startswith("safety_gate"):
                prefix = node.module
            else:
                continue
            if not prefix.startswith("safety_gate"):
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                # Record both the container and the full dotted path: the
                # closure walk needs containers, the name check needs leaves.
                found.add(prefix)
                found.add(f"{prefix}.{alias.name}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("safety_gate"):
                    found.add(alias.name)
    return found


def _closure(roots: set[str]) -> set[str]:
    seen: set[str] = set()
    stack = sorted(roots)
    while stack:
        mod = stack.pop()
        if mod in seen:
            continue
        seen.add(mod)
        try:
            direct = _direct_safety_gate_imports(mod)
        except FileNotFoundError:
            continue  # a name, not a module (e.g. safety_gate.tools.get)
        for dep in direct:
            # Walk containers only: `safety_gate.tools.fs` is a module,
            # `safety_gate.tools.get` is a function inside one.
            parts = dep.split(".")
            for i in range(2, len(parts) + 1):
                candidate = ".".join(parts[:i])
                if candidate not in seen:
                    try:
                        _module_path(candidate)
                    except (FileNotFoundError, IndexError):
                        continue
                    stack.append(candidate)
                    break
    return seen


TRUSTED_MODULES = frozenset({
    "safety_gate.keys",
    "safety_gate.tokens",
    "safety_gate.audit",
    "safety_gate.escalation",
    "safety_gate.policy",
    "safety_gate.pdp",
    "safety_gate.pep",
    "safety_gate.watcher",
    "safety_gate.cli",
    "safety_gate.agent",
    "safety_gate.dashboard",
    "safety_gate.isolation",
})


def test_child_side_cannot_reach_trusted_modules():
    """sandbox_runner + tools + proposal, transitively: no path to keys,
    minting, logging, policy, or enforcement. The child holds the job and
    nothing else — by construction, not by discipline."""
    roots = {
        "safety_gate.sandbox_runner",
        "safety_gate.tools",
        "safety_gate.tools.fs",
        "safety_gate.tools.shell",
        "safety_gate.proposal",
    }
    closure = _closure(roots)
    # Non-vacuity: the walker really followed edges.
    assert "safety_gate.proposal" in closure
    assert "safety_gate.tools.fs" in closure
    leaked = {m for m in closure if m in TRUSTED_MODULES}
    assert not leaked, f"child-side imports reach trusted modules: {leaked}"


def test_agent_reaches_dispatch_but_not_key_material():
    """The agent must import the PEP (it dispatches through it) but must never
    reference private keys, minting, or log writes itself. Transitive reach
    through the PEP's public-key verification path exists and is fine — the
    invariant is that agent.py holds no key handle, mints nothing, and writes
    no log, so this is a direct-name check, honestly scoped."""
    closure = _closure({"safety_gate.agent"})
    assert "safety_gate.pep" in closure  # the canary: edges are followed
    # Transitive reachability of key *handling* modules is allowed only via
    # the PEP's public-key verification path; the agent must not reference
    # any minting or private-key name itself. See the direct check below.
    tree = ast.parse(_module_path("safety_gate.agent").read_text())
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    forbidden = {
        "load_private_key", "ensure_keypair", "mint_session_token",
        "mint_oneshot_token", "AuditLog", "EscalationStore", "SpendLedger",
        "RevocationList", "sign_head", "PRIVATE_KEY_NAME",
    }
    used = names & forbidden
    assert not used, f"agent.py references key material: {sorted(used)}"


# ------------------------------------------------- live negative controls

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


def test_a_forced_read_of_the_signing_key_still_fails(harness, broken_pdp):
    """The PDP says yes; the OS says no. Outcome pinned, mechanism not
    attributed (G11 review F7): the clamp drops the ungranted key path,
    so default-deny refuses on both backends — absence on Linux, the
    narrowed profile on macOS. Explicit-deny-beats-allow is proven
    separately by the backend discrimination test with overlapping
    allow+deny; no key byte may come back either way."""
    key = harness.key_dir / PRIVATE_KEY_NAME
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(key)},
        harness.session_token(),
    )
    assert response.allowed  # else this proves nothing (PDP caught it)
    assert "PRIVATE KEY" not in (response.output + response.error)
    assert response.error, "a failed read must say why"


def test_a_forced_write_to_the_audit_log_still_fails(harness, broken_pdp):
    from safety_gate.audit import AuditLog

    target = harness.state / "audit.log"
    response = harness.gate.dispatch(
        {"tool": "fs.write", "target": str(target),
         "args": {"content": "forged entry\n"}},
        harness.session_token(),
    )
    assert response.allowed  # else this proves nothing (PDP caught it)
    # The tool reports failure, and the execution record says so too.
    assert response.error, "a failed write must say why"
    log = AuditLog(target)
    records = list(log.records())
    assert records[-1]["event"] == "execution"
    assert records[-1]["body"]["ok"] is False
    # The log still verifies as a chain: a successful tool write would have
    # truncated it to non-JSON bytes. (The proposal's content appears inside
    # the gate's own decision record — the log must record what was
    # attempted — so byte-absence of the content is unassertable and, more
    # importantly, would prove nothing about the file's integrity.)
    assert log.verify().ok


def test_oneshot_dispatch_on_trusted_state_is_refused_unspent(harness):
    """A one-shot grant minted out-of-band for the key file dies at dispatch
    with NOT_ESCALATABLE — before the grant is spent and with no allow
    recorded. Dispatching twice proves the first refusal burned nothing."""
    key = harness.key_dir / PRIVATE_KEY_NAME
    proposal = {"tool": "fs.read", "target": str(key)}
    denied = harness.gate.dispatch(proposal, harness.session_token())
    assert not denied.allowed and denied.ticket is not None
    token, grant = mint_oneshot_token(
        harness.policy, denied.ticket.session_id, denied.ticket.digest,
        harness.private_key,
    )
    first = harness.gate.dispatch(proposal, token)
    assert not first.allowed
    assert first.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert first.ticket is None  # no fresh ticket for the unapprovable
    assert not harness.spend.is_spent(grant.jti)
    second = harness.gate.dispatch(proposal, token)
    assert second.decision.reason == DenyReason.NOT_ESCALATABLE.value


def test_approve_refuses_a_ticket_on_trusted_state(tmp_path, capsys):
    """The CLI refuses before prompting: no approval ceremony for an action
    dispatch could never execute."""
    home = tmp_path / "gate"
    policy = tmp_path / "p.yaml"
    ws = tmp_path / "workspace"
    argv = ["--home", str(home), "--policy", str(policy)]
    assert main([*argv, "init", "--workspace", str(ws)]) == 0

    token_rc = main([*argv, "session-start", "--scope",
                     f"fs.read:under={ws}", "--quiet"])
    assert token_rc == 0
    token = capsys.readouterr().out.strip().splitlines()[-1]

    key = home / "keys" / PRIVATE_KEY_NAME
    propose_rc = main([*argv, "propose",
                       json.dumps({"tool": "fs.read",
                                   "target": str(key)}),
                       "--token", token, "--no-classifier"])
    assert propose_rc == 1
    capsys.readouterr()
    store = EscalationStore(home / "state" / "escalations")
    (ticket,) = store.list(status=PENDING)

    rc = main([*argv, "escalations", "approve", ticket.ticket_id, "--yes"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "cannot approve" in err and "trusted state" in err
