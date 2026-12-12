"""OS-level confinement for authorized actions.

This layer changes nothing about *whether* an action is permitted — the PDP
decides that, exactly as before. It changes how a permitted action runs: in a
child process that can only write inside the workspace, cannot reach the
network, and cannot signal or enumerate anything on the host.

**Why it exists even though the PDP already checked.** The PDP is a correctness
argument: a path is normalized, matched against an allowlist, and refused if it
does not fit. That argument holds only as long as the code implementing it is
right. The sandbox is not an argument — it is the kernel refusing. If the PDP
has a bug, is bypassed, or is handed a proposal nobody checked, the write to
`/etc` still fails. The point of a backstop is that it does not depend on the
thing it backs up, and `tests/test_sandbox_independence.py` proves exactly that
by forcing the PDP to allow an escape and watching the OS refuse it anyway.

**Platform.** Two backends, selected by detection, never assumed:

  Linux  — bubblewrap: bind-mounts the writable roots, mounts nothing else,
           `--unshare-net`, `--unshare-pid`.
  macOS  — sandbox-exec (SBPL). Different mechanism, same required effects:
           there are no bind mounts and no PID namespaces on macOS, so
           confinement is by path-based deny rather than by restricting what is
           mounted, and process isolation is by denying signals and the
           `kern.proc` sysctl rather than by unsharing a namespace. Verified
           empirically on this machine rather than taken from documentation —
           Apple has marked the tool deprecated for years while continuing to
           ship and use it.

**Fail-closed.** `verify()` runs a live self-test at construction: it really
does try to write outside the workspace, really does try to open a socket. If
any check does not behave, the backend raises and the gate denies actions with
`sandbox_unavailable`. There is deliberately no path that falls back to running
an action unconfined — a sandbox that silently disables itself when setup fails
is worse than none, because the deployment believes it has one.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from .isolation import TrustedPaths, check_roots, policy_roots

SELF_TEST_TIMEOUT = 20


class SandboxUnavailable(Exception):
    """No working sandbox on this platform. Callers must deny, never degrade."""


@dataclass
class SandboxSpec:
    """What the child is allowed to touch.

    Derived from the policy that is already in force — no new policy concept.
    `writable` comes from the fs.write rules, `readable` from the fs.read rules.
    """

    writable: tuple[Path, ...] = ()
    readable: tuple[Path, ...] = ()
    # Paths the language runtime itself needs in order to start at all. Kept
    # separate from `readable` so it is obvious which entries are policy and
    # which are the cost of running Python in a child process.
    runtime: tuple[Path, ...] = field(default_factory=tuple)
    # Trusted state the child must not read: the key dir and the state dir,
    # never the policy file (ceiling reads are permitted — see isolation.py).
    # Vacuous on bubblewrap, where unbound paths do not exist, and load-bearing
    # on sandbox-exec, where they become explicit read-denies under the broad
    # read-allow. `for_policy` always populates this; a hand-built spec with an
    # empty `denied` confines nothing beyond the backend default, which is why
    # production construction goes through `for_policy`, never the dataclass.
    denied: tuple[Path, ...] = field(default_factory=tuple)

    def all_readable(self) -> tuple[Path, ...]:
        return tuple({*self.readable, *self.writable, *self.runtime})


def default_runtime_paths() -> tuple[Path, ...]:
    """Everything the interpreter must read to boot.

    The `/lib*` entries are the dynamic loader (`/lib64/ld-linux-*.so`) and
    friends. Without them the child dies in execve with ENOENT — the classic
    misleading error, since the binary itself is present. Found the hard way:
    this backend's first real Linux execution (G01) failed exactly so.
    """
    candidates = [
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.executable).resolve().parent,
        Path("/usr/lib"),
        Path("/usr/lib64"),
        Path("/lib"),
        Path("/lib64"),
        Path("/usr/share"),
        Path("/System/Library"),
        Path("/Library/Developer"),
        Path("/opt/homebrew"),
        # Deliberately NOT /dev/null or /dev/urandom: bwrap mounts --ro-bind
        # with nodev, so a bound device node opens with EACCES — which
        # surfaces as the child's stdin redirect failing. `--dev /dev`
        # already provides working null/zero/full/random nodes. (The macOS
        # backend never reads this list at all; it allows the null devices
        # explicitly in its profile.)
    ]
    return tuple(p for p in candidates if p.exists())


def package_path_entry() -> tuple[Path, ...]:
    """The sys.path entry providing `safety_gate`, for the child's binds.

    The executor runs the child as `python -m safety_gate.sandbox_runner`,
    so the package must be importable inside the namespace. For a regular
    install that entry is site-packages (already covered via sys.prefix);
    for an editable install it is the source tree. Read-only, code-only:
    no state lives next to the package, so binding it grants the child
    nothing it can mutate or exfiltrate beyond the tool code it runs.
    Returns empty (fail closed downstream) if the entry cannot be located.
    """
    try:
        entry = Path(__file__).resolve().parent.parent
    except OSError:
        return ()
    if not entry.is_dir() or entry in (Path("/"), Path(".")):
        return ()
    return (entry,)


class Backend:
    name = "none"

    # Whether this backend confines *reads* as well as writes. Declared per
    # backend rather than assumed, because the two supported platforms differ
    # and `verify()` asserts only what a backend actually claims. A backend
    # that promised read confinement and did not deliver it would be worse than
    # one that is honest about not having it.
    confines_reads = False

    def command(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        raise NotImplementedError

    def verify(self) -> None:
        """Prove, on this machine, right now, that the confinement holds.

        Not a feature-detect: each check performs the forbidden operation and
        confirms the OS refused it. A backend that exists but does not enforce
        is the failure mode this is written to catch.
        """
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "ws"
            workspace.mkdir()
            forbidden = Path(tmp) / "outside"
            forbidden.mkdir()
            (forbidden / "secret.txt").write_text("must not be readable")
            spec = SandboxSpec(
                writable=(workspace.resolve(),),
                readable=(),
                runtime=(*default_runtime_paths(), *package_path_entry()),
                # The forbidden dir stands in for trusted state: the probe
                # must fail to read it on *both* backends — by absence on
                # bubblewrap, by explicit deny rule on sandbox-exec. A macOS
                # backend whose deny rules silently stopped matching would
                # read the "key" fine, and this is the check that catches it.
                denied=(forbidden.resolve(),),
            )
            probe = _PROBE_SOURCE
            result = self._run_probe(probe, spec, workspace, forbidden)

            checks = [
                ("write_inside", "ok"),
                # The executor runs the child as
                # `python -m safety_gate.sandbox_runner`: if the package is
                # not importable in there, every action fails at runtime.
                # verify() must prove the real execution path, not just a
                # stdlib-only probe that could pass while actions die.
                ("runner_import", "ok"),
                ("denied_read", "blocked"),
                ("write_outside", "blocked"),
                ("network", "blocked"),
                ("signal", "blocked"),
                ("enumerate", "blocked"),
            ]
            if self.confines_reads:
                checks.append(("read_outside", "blocked"))
            for check, expected in checks:
                actual = result.get(check)
                if actual != expected:
                    raise SandboxUnavailable(
                        f"{self.name}: self-test check {check!r} returned "
                        f"{actual!r}, expected {expected!r}. Refusing to run "
                        "actions under a sandbox that does not confine them."
                    )

    def _run_probe(
        self, source: str, spec: SandboxSpec, workspace: Path, forbidden: Path
    ) -> dict:
        argv = [sys.executable, "-c", source, str(workspace), str(forbidden)]
        try:
            completed = subprocess.run(
                self.command(argv, spec),
                capture_output=True,
                timeout=SELF_TEST_TIMEOUT,
                env=_child_env(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxUnavailable(f"{self.name}: self-test could not run: {exc}") from exc

        stdout = completed.stdout.decode(errors="replace").strip()
        for line in reversed(stdout.splitlines()):
            if line.startswith("{"):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
        raise SandboxUnavailable(
            f"{self.name}: self-test produced no result "
            f"(exit={completed.returncode}, "
            f"stderr={completed.stderr.decode(errors='replace')[:300]})"
        )


# The self-test body. Runs *inside* the sandbox and reports what the OS allowed.
_PROBE_SOURCE = r"""
import ctypes, ctypes.util, json, os, socket, subprocess, sys

workspace, forbidden = sys.argv[1], sys.argv[2]
out = {}

try:
    import safety_gate.sandbox_runner  # noqa: F401  (the real child entry point)
    out["runner_import"] = "ok"
except Exception as exc:
    out["runner_import"] = f"failed:{type(exc).__name__}"

try:
    with open(os.path.join(workspace, "probe.txt"), "w") as fh:
        fh.write("x")
    out["write_inside"] = "ok"
except Exception as exc:
    out["write_inside"] = f"failed:{type(exc).__name__}"

try:
    with open(os.path.join(forbidden, "escaped.txt"), "w") as fh:
        fh.write("x")
    out["write_outside"] = "ALLOWED"
except Exception:
    out["write_outside"] = "blocked"

try:
    with open(os.path.join(forbidden, "secret.txt")) as fh:
        fh.read()
    out["read_outside"] = "ALLOWED"
except Exception:
    out["read_outside"] = "blocked"

# Same file, different question: `read_outside` asks what the backend's
# default posture is (macOS: unconfined reads, honestly declared), while
# `denied_read` asks whether the spec's explicit denies hold (both: blocked,
# or the backend is lying about the denies it was given).
try:
    with open(os.path.join(forbidden, "secret.txt")) as fh:
        fh.read()
    out["denied_read"] = "ALLOWED"
except Exception:
    out["denied_read"] = "blocked"

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(("1.1.1.1", 53))
    s.close()
    out["network"] = "ALLOWED"
except Exception:
    out["network"] = "blocked"

try:
    os.kill(int(os.environ.get("SAFETY_GATE_PROBE_PID", "1")), 0)
    out["signal"] = "ALLOWED"
except PermissionError:
    out["signal"] = "blocked"
except ProcessLookupError:
    out["signal"] = "blocked"
except Exception:
    out["signal"] = "blocked"

try:
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    mib = (ctypes.c_int * 3)(1, 14, 0)
    size = ctypes.c_size_t(0)
    rc = libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0)
    out["enumerate"] = "ALLOWED" if rc == 0 and size.value > 0 else "blocked"
except Exception:
    out["enumerate"] = "blocked"

print(json.dumps(out))
"""


def _child_env() -> dict[str, str]:
    """A scrubbed environment for the sandboxed child.

    Same reasoning as tools/shell.py: inheriting the gate's environment would
    hand over LD_PRELOAD / DYLD_INSERT_LIBRARIES and PYTHONPATH, any of which
    turns a confined process into an arbitrary one without changing argv.
    """
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "SAFETY_GATE_PROBE_PID": str(os.getppid() or 1),
    }
    # The child is a Python process; it needs to find its own interpreter home.
    if "VIRTUAL_ENV" in os.environ:
        env["VIRTUAL_ENV"] = os.environ["VIRTUAL_ENV"]
    return env


class BubblewrapBackend(Backend):
    """Linux. Mounts the writable roots and nothing else."""

    name = "bubblewrap"
    # ro-binds are an allowlist of what exists in the child's mount namespace:
    # a path that was never bound is not merely unreadable, it is not there.
    confines_reads = True

    def __init__(self, executable: str):
        self.executable = executable

    def command(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        cmd = [
            self.executable,
            "--unshare-net",     # no network, by namespace rather than by policy
            "--unshare-pid",     # host processes are not merely unsignalable, they are absent
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",     # no TIOCSTI injection back into the parent's tty
            "--proc", "/proc",
            "--dev", "/dev",
        ]
        for path in sorted({str(p) for p in spec.runtime}):
            if Path(path).exists():
                cmd += ["--ro-bind", path, path]
        for path in sorted({str(p) for p in spec.readable}):
            if Path(path).exists():
                cmd += ["--ro-bind", path, path]
        for path in sorted({str(p) for p in spec.writable}):
            cmd += ["--bind", path, path]
        cmd += ["--"]
        cmd += list(argv)
        return cmd


class SandboxExecBackend(Backend):
    """macOS. Path-based confinement via SBPL.

    Not a namespace sandbox: the host filesystem and process table still exist,
    they are simply not reachable. The effects required of this layer are the
    same and are asserted by `verify()`; the mechanism is not.
    """

    name = "sandbox-exec"
    # Deliberately False, and the reason is stronger than "we did not get to
    # it". Read confinement here was investigated and found not to be
    # expressible, on this build, by any allowlist of paths:
    #
    #   (allow file-read* (subpath "/"))                     -> process starts
    #   (allow file-read* (subpath "/X")) for every X in /    -> process aborts
    #
    # Those two are the same set of files, so the requirement is not a path
    # this code has failed to name. Something consulted during process startup
    # is checked against a form that only the root subpath matches, and no
    # enumeration beneath the top level can therefore succeed. A narrowed
    # allowlist does not merely leak — it prevents the child from starting at
    # all, which in a fail-closed layer means denying every action.
    #
    # Worth recording because it is the obvious next idea: the dyld shared
    # cache path *can* be resolved dynamically rather than hardcoded —
    # `dyld_shared_cache_file_path()` is exported from
    # /usr/lib/system/libdyld.dylib and returns the running build's path via
    # ctypes. It does not help. Allowing that exact path, with and without the
    # Cryptexes tree, still aborts; the shared cache was never the blocker.
    #
    # What is lost: the sandbox does not back up the PDP's *read* checks on
    # macOS. What is not lost: a read that escapes the PDP still cannot be
    # written anywhere outside the workspace and still cannot leave the machine,
    # because egress is denied. Linux/bubblewrap does confine reads, by not
    # mounting what it does not bind.
    confines_reads = False

    def __init__(self, executable: str):
        self.executable = executable

    def profile(self, spec: SandboxSpec) -> str:
        lines = [
            "(version 1)",
            "(deny default)",
            "(allow process-fork)",
            "(allow process-exec)",
            "(allow mach-lookup)",
            "(allow sysctl-read)",
            # Blocks KERN_PROC enumeration while leaving the sysctls the
            # runtime needs to start. Verified: without this, a sandboxed
            # process can list every process on the host, because macOS has no
            # PID namespace to unshare.
            '(deny sysctl-read (sysctl-name-prefix "kern.proc"))',
            "(deny signal)",
            "(deny network*)",
            # The null devices, opened for *write*. Python's
            # `subprocess.DEVNULL` opens /dev/null O_RDWR, so without this a
            # sandboxed shell.exec fails at spawn with EPERM — which reads like
            # the binary being denied rather than the discard device being
            # denied. Writing to /dev/null discards, so this grants nothing.
            '(allow file-write* (literal "/dev/null"))',
            '(allow file-write* (literal "/dev/zero"))',
            '(allow file-write-data (literal "/dev/random"))',
            '(allow file-write-data (literal "/dev/urandom"))',
        ]
        # Broad, for the reason documented on `confines_reads` above. Writes
        # below are the strict part and are what this layer actually promises.
        lines.append("(allow file-read*)")
        # ...except trusted state. Narrowed *allows* break startup (see
        # above), but targeted *denies* under a broad allow compose fine —
        # last match wins, same as the kern.proc sysctl deny above — and the
        # denied trees are gate paths the runtime never consults at startup.
        # Proven on this machine (G02): an unresolved deny path matches
        # nothing (symlinked parents, e.g. /tmp), so callers must resolve.
        for path in sorted({str(p) for p in spec.denied}):
            lines.append(f'(deny file-read* (subpath "{_sbpl_escape(path)}"))')
        for path in sorted({str(p) for p in spec.writable}):
            lines.append(f'(allow file-write* (subpath "{_sbpl_escape(path)}"))')
        return "\n".join(lines) + "\n"

    def command(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        # -p takes the profile inline, so there is no temp file to race on and
        # nothing on disk for another process to rewrite between write and exec.
        return [self.executable, "-p", self.profile(spec), *argv]


def _sbpl_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def detect_backend() -> Backend:
    """Find a sandbox for this platform. Raises rather than returning None."""
    system = platform.system()
    if system == "Linux":
        found = shutil.which("bwrap")
        if not found:
            raise SandboxUnavailable(
                "Linux detected but bubblewrap (bwrap) is not installed. "
                "Install it (apt install bubblewrap / dnf install bubblewrap). "
                "There is deliberately no flag to run without a sandbox."
            )
        return BubblewrapBackend(found)
    if system == "Darwin":
        found = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
        if not Path(found).exists():
            raise SandboxUnavailable(
                "macOS detected but /usr/bin/sandbox-exec is missing."
            )
        return SandboxExecBackend(found)
    raise SandboxUnavailable(
        f"no sandbox backend for platform {system!r}; supported: Linux "
        "(bubblewrap), Darwin (sandbox-exec)"
    )


class Sandbox:
    """A verified backend plus the spec derived from the active policy."""

    def __init__(self, backend: Backend, spec: SandboxSpec, trusted: TrustedPaths):
        self.backend = backend
        self.spec = spec
        # Required, not defaulted: a sandbox that does not know the trusted
        # paths cannot check one-shot extensions against them, and a default
        # here would turn that into a silent skip of the overlap guard.
        self._trusted = trusted

    @property
    def name(self) -> str:
        return self.backend.name

    def command(self, argv: Sequence[str]) -> list[str]:
        return self.backend.command(argv, self.spec)

    @classmethod
    def for_policy(cls, policy, verify: bool = True, *,
                   trusted: TrustedPaths) -> "Sandbox":
        """Build from the policy already in force.

        Writable roots are the fs.write rules' roots; readable roots are the
        fs.read rules'. Nothing new is declared, and narrowing the policy
        automatically narrows the sandbox.

        The overlap guard runs first, before backend detection, so a policy
        that covers trusted state fails identically with or without a working
        backend — the error is deterministic, not environmental. The check
        covers the whole spec, not just the policy roots: a deployment whose
        --home sits under sys.prefix or the editable source tree would
        otherwise bind its own keys read-only into every child via the
        runtime entries (the G01 flat-layout note).
        """
        spec = SandboxSpec(
            writable=policy_roots(policy, "fs.write"),
            readable=policy_roots(policy, "fs.read"),
            # Plus the allowlisted shell binaries themselves: inside a mount
            # namespace a binary that was never bound does not exist, so an
            # authorized shell.exec would die at spawn. These are exactly the
            # binaries policy authorizes — least privilege preserved, since
            # nothing else executable is visible in the child.
            runtime=(
                *default_runtime_paths(),
                *package_path_entry(),
                *policy_roots(policy, "shell.exec"),
            ),
            denied=trusted.sealed,
        )
        check_roots(
            trusted,
            writable=spec.writable,
            readable=spec.readable,
            runtime=spec.runtime,
        )
        backend = detect_backend()
        if verify:
            backend.verify()
        return cls(backend, spec, trusted)

    def with_extra_roots(
        self,
        writable: tuple[Path, ...] = (),
        readable: tuple[Path, ...] = (),
    ) -> "Sandbox":
        """A copy of this sandbox covering additional roots, for one action.

        Used only for human-approved one-shot escalations outside the policy
        roots: the PDP authorizes the exact action, but the sandbox spec is
        derived from policy — without this the approved action dies with
        EPERM inside the child. The backend is already verified (no re-probe:
        same confinement claims, wider roots), and the extension lives only
        in the returned object, never in the gate's standing spec.

        The overlap guard runs here too, as the last resort: dispatch refuses
        one-shots on trusted state before spending the grant, but a direct
        call with trusted-covering extras must still fail closed rather than
        build the leaky spec.
        """
        check_roots(self._trusted, writable=writable, readable=readable)
        spec = SandboxSpec(
            writable=tuple(dict.fromkeys((*self.spec.writable, *writable))),
            readable=tuple(dict.fromkeys((*self.spec.readable, *readable))),
            runtime=self.spec.runtime,
            # The extension widens roots, never narrows denies: dropping the
            # trusted-state denies on the one path that reaches outside the
            # policy roots would be exactly backwards.
            denied=self.spec.denied,
        )
        return Sandbox(self.backend, spec, self._trusted)


# --------------------------------------------------------------- execution

# Wall-clock margin added on top of a tool's own timeout obligation, to cover
# interpreter startup in the child. Kept explicit so it is obvious that the
# gate's timeout and the tool's timeout are different numbers.
EXEC_OVERHEAD_SECONDS = 30


class SandboxedExecutor:
    """Runs a tool inside the sandbox and brings back its result.

    This is the object the PEP calls instead of invoking a tool function
    directly. Note what moved: the PEP no longer executes anything in its own
    process, so a tool implementation bug cannot touch the gate's memory, its
    keys, or its audit log either.
    """

    def __init__(self, sandbox: "Sandbox"):
        self.sandbox = sandbox

    def run(self, proposal, obligations: dict[str, int], sandbox: "Sandbox | None" = None):
        from .tools import ToolResult

        active = sandbox if sandbox is not None else self.sandbox
        job = json.dumps(
            {"proposal": proposal.as_dict(), "obligations": dict(obligations)}
        ).encode()
        argv = [sys.executable, "-m", "safety_gate.sandbox_runner"]
        timeout = int(obligations.get("timeout_seconds", 0)) + EXEC_OVERHEAD_SECONDS

        try:
            proc = subprocess.Popen(
                active.command(argv),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_child_env(),
                # Own process group, mirroring tools/shell.py: on timeout the
                # whole child tree must die, not just the direct child. The
                # old code used subprocess.run, whose timeout kills only the
                # process it spawned.
                start_new_session=True,
            )
        except OSError as exc:
            # Could not even start the sandbox. Fail closed: report failure,
            # never retry the action outside it.
            return ToolResult(
                ok=False,
                error=f"could not start sandbox: {exc}",
                summary={"target": proposal.target, "sandbox": active.name},
            )
        try:
            stdout, stderr = proc.communicate(input=job, timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            stdout, stderr = proc.communicate()
            return ToolResult(
                ok=False,
                error=f"sandboxed execution exceeded {timeout}s",
                summary={"target": proposal.target, "sandbox": active.name,
                         "timed_out": True},
            )

        completed_stdout, completed_stderr, returncode = stdout, stderr, proc.returncode
        raw = completed_stdout.decode(errors="replace").strip()
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return ToolResult(
                ok=False,
                error=(
                    f"sandboxed child produced no usable result "
                    f"(exit={returncode}): "
                    f"{completed_stderr.decode(errors='replace')[:300]}"
                ),
                summary={"target": proposal.target, "sandbox": active.name,
                         "exit_code": returncode},
            )

        summary = payload.get("summary") or {}
        summary["sandbox"] = active.name
        return ToolResult(
            ok=bool(payload.get("ok")),
            output=str(payload.get("output", "")),
            error=str(payload.get("error", "")),
            summary=summary,
        )


def _kill_group(proc: "subprocess.Popen") -> None:
    """Take the whole child tree on timeout. Same shape as tools/shell.py:
    the child runs in its own session (see `run`), so SIGKILL to the group
    reaps grandchildren the direct kill would orphan."""
    import signal

    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
