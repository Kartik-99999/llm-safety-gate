"""G08: sandbox verification.

D1 — deployed profiles: the confinement probe runs under a spec derived
the way production derives it (for_action + session-style clamp), wired
into for_policy; the standing spec passes preflight.
D2 — probe honesty: denials must fail with the refusal errno (EPERM on
sandbox-exec, ENOENT/ESRCH/ENETUNREACH on bubblewrap); ALLOWED,
wrong-errno, and missing reports fail with distinct causes; sibling
(default-deny) and forbidden (explicit-deny) are separate fixtures with
parent-side positive controls.
D3 — preflight: the built artifact is validated before every exec;
malformed specs refuse without spawning, and dispatch denies them.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from safety_gate.policy import load_policy
from safety_gate.sandbox import (
    Backend,
    BubblewrapBackend,
    Sandbox,
    SandboxedExecutor,
    SandboxExecBackend,
    SandboxSpec,
    SandboxUnavailable,
    default_runtime_paths,
    package_path_entry,
)


def _spec(tmp_path: Path) -> SandboxSpec:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    denied_dir = tmp_path / "denied"
    denied_dir.mkdir(exist_ok=True)
    return SandboxSpec(
        writable=(ws.resolve(),),
        readable=(),
        runtime=(*default_runtime_paths(), *package_path_entry()),
        denied=(denied_dir.resolve(),),
    )


# ------------------------------------------------- D1 deployed profiles

def test_verify_deployed_passes_on_the_real_backend(harness):
    """The derivation pipeline (not just the mechanism) confines, on this
    machine, right now."""
    harness.gate._executor.sandbox.verify_deployed()


def test_for_policy_verifies_mechanism_and_derivation(tmp_path, monkeypatch):
    """Wiring: verify=True runs backend.verify AND verify_deployed;
    verify=False runs neither. No spawns — the behavior is proven by the
    tests that really run them."""
    from safety_gate.isolation import TrustedPaths
    from safety_gate.keys import ensure_keypair

    key_dir = tmp_path / "keys"
    ensure_keypair(key_dir)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "version: 1\n"
        "defaults: {session_ttl_seconds: 900, escalation_ttl_seconds: 300}\n"
        "rules:\n"
        "  - id: r\n"
        "    tool: fs.read\n"
        f"    target: {{under: [\"{workspace}\"]}}\n"
        "    args: {max_bytes: 64}\n"
    )
    calls: list[str] = []
    monkeypatch.setattr(Backend, "verify",
                        lambda self: calls.append("mechanism"))
    monkeypatch.setattr(Sandbox, "verify_deployed",
                        lambda self: calls.append("deployed"))
    trusted = TrustedPaths(key_dir, tmp_path / "state", policy_path)

    Sandbox.for_policy(load_policy(policy_path), trusted=trusted)
    assert calls == ["mechanism", "deployed"]

    calls.clear()
    Sandbox.for_policy(load_policy(policy_path), verify=False,
                       trusted=trusted)
    assert calls == []


# ------------------------------------------------------- D2 probe honesty

def test_passthrough_names_the_allowed_operation(sandbox_backend):
    """A backend that confines nothing fails every denial as ALLOWED — the
    verdict names success, not just mismatch."""
    backend = sandbox_backend

    class Passthrough(type(backend)):
        def command(self, argv, spec):
            return list(argv)

    with pytest.raises(SandboxUnavailable, match="SUCCEEDED"):
        Passthrough(getattr(backend, "executable", "/usr/bin/true")).verify()


def test_wrong_errno_fails_as_environmental_not_enforcement(monkeypatch, tmp_path):
    """A denial with the wrong errno (here: a macOS read failing ENOENT, as
    a missing fixture would) fails as environment — never a quiet pass."""
    backend = SandboxExecBackend("/usr/bin/sandbox-exec")
    report = {
        "runner_import": "ok", "write_inside": "ok", "read_inside": "ok",
        "signal_self": "ok", "write_denied": "blocked:EPERM",
        "denied_read": "blocked:ENOENT", "read_outside": "blocked:EPERM",
        "write_outside": "blocked:EPERM", "network": "blocked:EPERM",
        "signal": "blocked:EPERM", "enumerate": "blocked:EPERM",
    }
    monkeypatch.setattr(Backend, "_run_probe", lambda self, *a: dict(report))
    with pytest.raises(SandboxUnavailable, match="not the OS refusing"):
        backend.check_confinement(_spec(tmp_path), None)  # type: ignore[arg-type]


def test_missing_check_report_fails_as_a_broken_probe(monkeypatch, tmp_path):
    """A check the probe never reported is a broken probe, not a pass."""
    backend = SandboxExecBackend("/usr/bin/sandbox-exec")
    report = {
        "runner_import": "ok", "write_inside": "ok", "read_inside": "ok",
        "signal_self": "ok", "write_denied": "blocked:EPERM",
        "denied_read": "blocked:EPERM", "read_outside": "blocked:EPERM",
        "write_outside": "blocked:EPERM",
        "signal": "blocked:EPERM", "enumerate": "blocked:EPERM",
    }
    monkeypatch.setattr(Backend, "_run_probe", lambda self, *a: dict(report))
    with pytest.raises(SandboxUnavailable, match="probe is broken"):
        backend.check_confinement(_spec(tmp_path), None)  # type: ignore[arg-type]


def test_verify_reports_a_dead_network_control_as_environment(sandbox_backend,
                                                             monkeypatch):
    """If loopback itself is broken, verify() refuses with a control
    failure — an environment verdict, never a backend verdict."""
    import socket as socket_mod

    def _dead(*args, **kwargs):
        raise OSError("simulated loopback failure")

    monkeypatch.setattr(socket_mod, "socket", _dead)
    with pytest.raises(SandboxUnavailable, match="control failed"):
        sandbox_backend.verify()


def test_sibling_and_forbidden_are_independently_denied_fixtures(
        sandbox_backend, tmp_path):
    """Both non-allowed dirs report denials with refusal errnos — two
    fixtures firing, not one dir asked twice."""
    from safety_gate.sandbox import _PROBE_SOURCE, _ProbeFixtures

    backend = sandbox_backend
    with _ProbeFixtures(backend.name) as fx:
        assert fx.sibling != fx.forbidden
        assert fx.sibling.is_dir() and fx.forbidden.is_dir()
        spec = SandboxSpec(
            writable=(fx.workspace,), readable=(),
            runtime=(*default_runtime_paths(), *package_path_entry()),
            denied=(fx.forbidden,),
        )
        assert fx.sibling not in spec.denied  # default posture, not explicit
        result = backend._run_probe(_PROBE_SOURCE, spec, fx)
    refused = {"blocked:" + e for e in backend.file_denial_errnos}
    assert result["denied_read"] in refused
    assert result["read_outside"] in refused


# ------------------------------------------------------------ D3 preflight

def test_preflight_passes_on_the_deployed_standing_spec(harness):
    harness.gate._executor.sandbox.backend.preflight(
        harness.gate._executor.sandbox.spec)


def test_preflight_passes_on_a_derived_action_spec(harness):
    """for_action already preflights at build; this pins that a clamped
    production derivation keeps passing as the builder evolves."""
    from safety_gate.normalize import normalize
    from safety_gate.proposal import ToolProposal

    proposal = normalize(ToolProposal(
        "fs.read", str(harness.workspace / "notes.txt")))
    from safety_gate.tokens import verify_token

    grant = verify_token(
        harness.session_token(), harness.gate.public_key)
    derived = harness.gate._executor.sandbox.for_action(
        proposal, clamp_to=[s.target for s in grant.scopes
                            if s.tool == "fs.read"])
    harness.gate._executor.sandbox.backend.preflight(derived.spec)


def test_preflight_refuses_relative_roots(tmp_path):
    backend = BubblewrapBackend("bwrap")
    spec = _spec(tmp_path)
    bad = SandboxSpec(writable=(Path("relative/dir"),),
                      readable=spec.readable, runtime=spec.runtime,
                      denied=spec.denied)
    with pytest.raises(SandboxUnavailable, match="absolute-and-normalized"):
        backend.preflight(bad)


def test_preflight_refuses_dotdot_roots(tmp_path):
    backend = BubblewrapBackend("bwrap")
    spec = _spec(tmp_path)
    bad = SandboxSpec(writable=(Path("/a/../b"),),
                      readable=spec.readable, runtime=spec.runtime,
                      denied=spec.denied)
    with pytest.raises(SandboxUnavailable, match="absolute-and-normalized"):
        backend.preflight(bad)


def test_preflight_refuses_empty_denies(tmp_path):
    backend = BubblewrapBackend("bwrap")
    spec = _spec(tmp_path)
    bad = SandboxSpec(writable=spec.writable, readable=spec.readable,
                      runtime=spec.runtime, denied=())
    with pytest.raises(SandboxUnavailable, match="no denied paths"):
        backend.preflight(bad)


def test_preflight_refuses_a_profile_without_deny_default(tmp_path):
    class NoDefault(SandboxExecBackend):
        def profile(self, spec):
            return super().profile(spec).replace("(deny default)\n", "")

    with pytest.raises(SandboxUnavailable, match="deny default"):
        NoDefault("/usr/bin/sandbox-exec").preflight(_spec(tmp_path))


def test_preflight_refuses_a_profile_missing_a_trusted_deny(tmp_path):
    class NoDeny(SandboxExecBackend):
        def profile(self, spec):
            return super().profile(spec).replace("(deny file-read*", "(allow file-read*", 1)

    # Sanity: the mangling must actually drop a deny rule, or this proves
    # nothing — a passing preflight on an un-mangled profile is the control.
    spec = _spec(tmp_path)
    mangled = NoDeny("/usr/bin/sandbox-exec").profile(spec)
    assert "(deny file-read*" in SandboxExecBackend(
        "/usr/bin/sandbox-exec").profile(spec)
    assert mangled.count("(deny file-read*") == \
        SandboxExecBackend("/usr/bin/sandbox-exec").profile(spec).count(
            "(deny file-read*") - 1
    with pytest.raises(SandboxUnavailable, match="no deny rule"):
        NoDeny("/usr/bin/sandbox-exec").preflight(spec)


def test_preflight_refuses_over_broad_allows(tmp_path):
    class Broad(SandboxExecBackend):
        def profile(self, spec):
            return super().profile(spec) + "(allow file-read*)\n"

    with pytest.raises(SandboxUnavailable, match="over-broad"):
        Broad("/usr/bin/sandbox-exec").preflight(_spec(tmp_path))


def test_preflight_refuses_a_command_missing_its_namespaces(tmp_path):
    class NoNet(BubblewrapBackend):
        def command(self, argv, spec):
            return [a for a in super().command(argv, spec)
                    if a != "--unshare-net"]

    with pytest.raises(SandboxUnavailable, match="unshare-net"):
        NoNet("bwrap").preflight(_spec(tmp_path))


def test_preflight_refuses_a_bind_touching_denied_state(tmp_path):
    backend = BubblewrapBackend("bwrap")
    denied = (tmp_path / "denied").resolve()
    denied.mkdir(exist_ok=True)
    under = denied / "sub"
    under.mkdir(exist_ok=True)
    spec = SandboxSpec(writable=(under,), readable=(), runtime=(),
                       denied=(denied,))
    with pytest.raises(SandboxUnavailable, match="touches denied"):
        backend.preflight(spec)


def test_executor_run_refuses_a_failing_spec_without_spawning(tmp_path):
    """preflight runs before Popen: a spec with no denies is refused with
    no child spawned (this backend path does not even exist)."""
    from safety_gate.normalize import normalize
    from safety_gate.proposal import ToolProposal

    backend = BubblewrapBackend("/nonexistent/bwrap")
    spec = _spec(tmp_path)
    bad = SandboxSpec(writable=spec.writable, readable=spec.readable,
                      runtime=spec.runtime, denied=())
    from safety_gate.isolation import TrustedPaths

    trusted = TrustedPaths(tmp_path / "keys", tmp_path / "state",
                           tmp_path / "policy.yaml")
    executor = SandboxedExecutor(Sandbox(backend, bad, trusted))
    proposal = normalize(ToolProposal(
        "fs.read", str(tmp_path / "ws" / "f.txt")))
    result = executor.run(proposal, {"timeout_seconds": 5})
    assert result.ok is False
    assert "confinement check" in result.error
    assert result.summary.get("preflight_failed") is True


def test_dispatch_denies_when_preflight_fails(harness, monkeypatch):
    """A builder bug surfaces as a sandbox_unavailable denial (no ticket),
    never as a traceback out of dispatch."""
    from safety_gate.decision import DenyReason
    from safety_gate.sandbox import Sandbox as SandboxCls

    def _broken(self, proposal, clamp_to):
        raise SandboxUnavailable("simulated builder bug")

    monkeypatch.setattr(SandboxCls, "for_action", _broken)
    response = harness.gate.dispatch(
        {"tool": "fs.read", "target": str(harness.workspace / "notes.txt")},
        harness.session_token(),
    )
    assert not response.allowed
    assert response.decision.reason == DenyReason.SANDBOX_UNAVAILABLE.value
    assert response.ticket is None
