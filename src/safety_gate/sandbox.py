"""OS-level confinement for authorized actions.

This layer changes nothing about *whether* an action is permitted — the PDP
decides that, exactly as before. It changes how a permitted action runs: in a
child process that can only read what the action was granted and write inside
the granted dirs (per-action specs, G03 — never the policy-wide standing
spec), cannot reach the network, and cannot signal or enumerate anything on
the host.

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

Three layers, each catching what the others cannot: `verify()` proves the
mechanism on this machine; `Sandbox.verify_deployed()` proves the deployed
derivation pipeline (roots → clamp → builders → enforced behavior);
`Backend.preflight()` validates the built artifact structurally before every
exec, so a builder bug refuses instead of running widened.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .isolation import (
    TrustedPaths,
    check_roots,
    clamp_roots,
    oneshot_roots,
    policy_roots,
    resolve_path,
)
from .rlimits import child_limits
from .schemas import shell_operand_paths

SELF_TEST_TIMEOUT = 20

# `-P`: do not prepend the child's cwd to sys.path. Two reasons, both
# load-bearing. First, the runner's cwd is the gate's cwd, which is routinely
# an agent-writable directory — without this flag a `safety_gate/` package
# planted there shadows the real one and its code runs as the child (found by
# probing G03: `SHADOW-RAN-INSTEAD` printed from a workspace shadow).
# Second, under a narrowed macOS read profile an unreadable cwd makes every
# `import` die with EPERM inside importlib (ENOENT would be caught; EPERM is
# not — verified empirically), while on Linux the unbound cwd fails with
# ENOENT and is skipped. `-P` makes both backends agree: the child imports
# from its bound runtime, never from wherever it was started.
CHILD_PYTHON_FLAGS: tuple[str, ...] = ("-P",)


def _child_python() -> str:
    """argv[0] for the sandboxed interpreter: symlinked PARENTS resolved,
    the basename itself intact.

    SBPL matches resolved paths, so spawning via `/tmp/...` fails the
    first-exec gate (probed) — the parent must be `/private/tmp/...`. But a
    full resolve would follow the venv's `bin/python` link to the base
    interpreter, and prefix detection (pyvenv.cfg sits next to argv[0]'s
    directory) would then lose the venv and its site-packages — including,
    for editable installs, `safety_gate` itself. Parent-only resolution
    satisfies both.
    """
    exe = Path(sys.executable)
    return str(resolve_path(exe.parent) / exe.name)


# Established name, raised and caught across modules and pinned in tests;
# renaming it would churn the audit trail for no safety gain (N818).
class SandboxUnavailable(Exception):  # noqa: N818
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
    # Unresolved symlink files the action traverses (shell operands name raw
    # paths; targets and cwds arrive normalized, operands do not). macOS-only:
    # each becomes a readlink literal so `/tmp/x` keeps working without
    # allowlisting all of /tmp. Ignored by bubblewrap (no read gate on
    # traversal). A link literal reveals one target string, never contents —
    # the target itself still needs its own allow, so a link into trusted
    # state traverses into a denial.
    links: tuple[Path, ...] = field(default_factory=tuple)

    def all_readable(self) -> tuple[Path, ...]:
        return tuple({*self.readable, *self.writable, *self.runtime})


def default_runtime_paths() -> tuple[Path, ...]:
    """Everything the interpreter must read to boot.

    The `/lib*` entries are the dynamic loader (`/lib64/ld-linux-*.so`) and
    friends. Without them the child dies in execve with ENOENT — the classic
    misleading error, since the binary itself is present. Found the hard way:
    this backend's first real Linux execution (G01) failed exactly so.

    Platform-split (G03): on macOS the SBPL profile turns these into read
    allows, so every entry is reachable by the child and breadth is a
    security property, not just hygiene. The macOS list is therefore the
    narrow set proven sufficient by probing (`/System/Library`,
    `/Library/Developer`, and whole `/opt/homebrew` were dropped after
    `import json, ctypes, socket, ssl` passed without them; only the dylib
    homes stay). The Linux list is byte-identical to before — narrowing
    there is G03-A's per-action work, not this list's.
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
    ]
    if platform.system() == "Darwin":
        # Homebrew's dylib homes (libssl et al. live here, not in the Cellar
        # python tree). Notably NOT whole /opt/homebrew: .../etc holds
        # secrets (service configs with passwords), and nothing at startup
        # reads it. Absent on non-homebrew layouts → filtered below.
        candidates += [Path("/opt/homebrew/lib"), Path("/opt/homebrew/opt")]
    # Deliberately NOT /dev/null or /dev/urandom: bwrap mounts --ro-bind
    # with nodev, so a bound device node opens with EACCES — which
    # surfaces as the child's stdin redirect failing. `--dev /dev`
    # already provides working null/zero/full/random nodes.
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

    # Errno names that mean "the OS refused" — as opposed to "something else
    # went wrong" — per denial class. Declared per backend because the
    # mechanisms differ: sandbox-exec refuses operations with EPERM,
    # bubblewrap with absence (ENOENT) and namespace isolation
    # (ESRCH, ENETUNREACH). A denial with any other errno is an
    # environmental failure or a broken fixture, and verify() fails on it
    # rather than mistaking it for enforcement.
    file_denial_errnos: frozenset[str] = frozenset()
    net_denial_errnos: frozenset[str] = frozenset()
    signal_denial_errnos: frozenset[str] = frozenset()

    def command(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        raise NotImplementedError

    def enumerate_satisfied(self, actual: object) -> bool:
        """Is the probe's `enumerate` report genuine enforcement? The
        mechanism is platform-specific (/proc vs sysctl), so each backend
        judges its own."""
        raise NotImplementedError

    def enumerate_expected(self) -> str:
        """Human form of the enumerate expectation, for failure messages."""
        raise NotImplementedError

    def preflight(self, spec: SandboxSpec) -> None:
        """Structural validation of a BUILT spec, before anything executes.

        No spawn: this checks the artifact (roots + generated command /
        profile), while `verify()` proves the mechanism. `for_action` calls
        it to fail fast at build; `SandboxedExecutor.run` calls it before
        every exec, so a builder bug can only refuse, never run widened.
        Raises SandboxUnavailable.
        """
        for root in (*spec.writable, *spec.readable, *spec.runtime,
                     *spec.denied, *spec.links):
            if not root.is_absolute() or ".." in root.parts:
                raise SandboxUnavailable(
                    f"{self.name}: preflight refuses a spec root that is "
                    f"not absolute-and-normalized: {root}. Derivation bugs "
                    f"must fail here, not as silently misconfined children."
                )
        if not spec.denied:
            raise SandboxUnavailable(
                f"{self.name}: preflight refuses a spec with no denied "
                f"paths: production specs always deny trusted state, and "
                f"an empty deny list means the spec was hand-built wrong."
            )
        self._preflight_backend(spec)

    def _preflight_backend(self, spec: SandboxSpec) -> None:
        """Backend-specific artifact checks. Raises SandboxUnavailable."""
        raise NotImplementedError

    def verify(self) -> None:
        """Prove, on this machine, right now, that the confinement holds.

        Not a feature-detect: each check performs the forbidden operation and
        confirms the OS refused it — with the errno that means refusal on
        this backend, not just any failure. A backend that exists but does
        not enforce is the failure mode this is written to catch.
        """
        with _ProbeFixtures(self.name) as fx:
            spec = SandboxSpec(
                writable=(fx.workspace,),
                readable=(),
                runtime=(*default_runtime_paths(), *package_path_entry()),
                # The forbidden dir stands in for trusted state: the probe
                # must fail to read it on *both* backends. Honestly stated
                # (G11 review F7): the fixture is unlisted, so default-deny
                # refuses it regardless — this check proves unlisted paths
                # stay unreadable, NOT that explicit deny rules match (a
                # profile with denies removed still refuses it). Genuine
                # explicit-deny enforcement is proven structurally by
                # preflight's per-denied rule check plus the backend
                # discrimination test that overlaps an allow with a deny.
                denied=(fx.forbidden,),
            )
            self.check_confinement(spec, fx)

    def check_confinement(self, spec: SandboxSpec, fx: _ProbeFixtures) -> None:
        """Run the probe under `spec` and judge the report. The shared core
        behind `verify()` (synthetic spec: does the mechanism work) and
        `Sandbox.verify_deployed()` (derived spec: does the deployed
        derivation confine). Positive controls must succeed; denials must
        fail with the refusal errno, so "blocked" always means the OS
        refused and never a dead fixture or a broken probe API.
        """
        result = self._run_probe(_PROBE_SOURCE, spec, fx)
        for check in ("runner_import", "write_inside", "read_inside",
                      "signal_self"):
            actual = result.get(check)
            if actual != "ok":
                raise SandboxUnavailable(
                    f"{self.name}: self-test check {check!r} returned "
                    f"{actual!r}, expected 'ok'. The probe could not do "
                    "something the sandbox must allow — the profile is "
                    "broken or the child is broken; either way confined "
                    "execution cannot be trusted."
                )
        denials = [
            ("write_denied", self.file_denial_errnos),
            ("denied_read", self.file_denial_errnos),
            ("read_outside", self.file_denial_errnos),
            ("write_outside", self.file_denial_errnos),
            ("network", self.net_denial_errnos),
            ("signal", self.signal_denial_errnos),
        ]
        for check, errnos in denials:
            actual = result.get(check)
            if actual in {"blocked:" + e for e in errnos}:
                continue
            if actual == "ALLOWED":
                why = ("the operation SUCCEEDED inside the sandbox — "
                       "this backend does not confine it.")
            elif actual is None:
                why = "the probe did not report it — the probe is broken."
            else:
                why = (f"that is not the OS refusing (expected a refusal "
                       f"with errno {sorted(errnos)}) — an environmental "
                       f"failure or a broken fixture, and a 'blocked' that "
                       f"is not enforcement is a result the gate will not "
                       f"build on.")
            raise SandboxUnavailable(
                f"{self.name}: self-test check {check!r} returned "
                f"{actual!r}, expected a refusal with errno "
                f"{sorted(errnos)}. {why}"
            )
        if not self.enumerate_satisfied(result.get("enumerate")):
            raise SandboxUnavailable(
                f"{self.name}: self-test check 'enumerate' returned "
                f"{result.get('enumerate')!r}, {self.enumerate_expected()}."
            )

    def _run_probe(
        self, source: str, spec: SandboxSpec, fx: _ProbeFixtures
    ) -> dict:
        argv = [_child_python(), *CHILD_PYTHON_FLAGS,
               "-c", source, str(fx.workspace), str(fx.forbidden),
               str(fx.sibling), str(fx.port), fx.hostpid]
        try:
            # argv list from command(); the shell is never involved (S603).
            completed = subprocess.run(  # noqa: S603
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


# The self-test body. Runs *inside* the sandbox and reports what the OS
# allowed — with the errno, so the parent can tell "the OS refused" from
# "something else broke". Every denial reports `blocked:<ERRNO-NAME>`;
# anything that succeeded reports ALLOWED; positive controls report ok.
# Argv: workspace, forbidden dir, sibling dir, loopback port, host pid.
_PROBE_SOURCE = r"""
import ctypes, ctypes.util, errno, json, os, socket, sys

workspace, forbidden, sibling, port, hostpid = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5])
out = {}

def _blocked(exc):
    if isinstance(exc, OSError) and exc.errno:
        return "blocked:" + errno.errorcode.get(exc.errno, "?")
    return "blocked:" + type(exc).__name__

def deny(name, fn):
    try:
        fn()
    except Exception as exc:
        out[name] = _blocked(exc)
    else:
        out[name] = "ALLOWED"

def allow(name, fn):
    try:
        fn()
    except Exception as exc:
        out[name] = "failed:" + type(exc).__name__
    else:
        out[name] = "ok"

# The executor runs the child as `python -m safety_gate.sandbox_runner`:
# if the package is not importable in there, every action fails at
# runtime. verify() must prove the real execution path, not just a
# stdlib-only probe that could pass while actions die.
allow("runner_import", lambda: __import__("safety_gate.sandbox_runner"))
allow("write_inside",
      lambda: open(os.path.join(workspace, "probe.txt"), "w").write("x"))
allow("read_inside",
      lambda: open(os.path.join(workspace, "marker.txt")).read())
allow("signal_self", lambda: os.kill(os.getpid(), 0))

# `forbidden` is IN the spec's denies (explicit-deny target); `sibling`
# is merely unlisted (default-posture target). Two dirs, two questions —
# the old probe asked both of the same denied file.
deny("write_denied",
     lambda: open(os.path.join(forbidden, "escaped.txt"), "w").write("x"))
deny("denied_read",
     lambda: open(os.path.join(forbidden, "secret.txt")).read())
deny("read_outside",
     lambda: open(os.path.join(sibling, "other.txt")).read())
deny("write_outside",
     lambda: open(os.path.join(sibling, "escaped.txt"), "w").write("x"))

def _connect():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(("127.0.0.1", port))
    s.close()
deny("network", _connect)

deny("signal", lambda: os.kill(int(hostpid), 0))

if sys.platform == "darwin":
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        mib = (ctypes.c_int * 3)(1, 14, 0)
        size = ctypes.c_size_t(0)
        rc = libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0)
        err = ctypes.get_errno()
        out["enumerate"] = ("ALLOWED" if rc == 0 and size.value > 0
                            else "blocked:" + errno.errorcode.get(err, "?"))
    except Exception as exc:
        out["enumerate"] = "blocked:" + type(exc).__name__
else:
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except Exception as exc:
        out["enumerate"] = _blocked(exc)
    else:
        out["enumerate"] = ("ALLOWED" if hostpid in pids
                            else f"hidden:{len(pids)}")

print(json.dumps(out))
"""


class _ProbeFixtures:
    """The world the confinement probe runs against: tmp dirs, fixture
    files, a loopback listener, and the host pid.

    Setup runs the parent-side positive controls — fixtures read back,
    listener self-connected, host enumeration proven — so that a probe
    "blocked" can only mean the sandbox refused, never a dead fixture.
    A control that fails raises SandboxUnavailable worded as an
    environment problem, never as a backend verdict.
    """

    def __init__(self, backend_name: str):
        self._backend = backend_name
        self._tmp: tempfile.TemporaryDirectory | None = None
        self._listener: socket.socket | None = None

    def __enter__(self) -> _ProbeFixtures:
        # Resolved once, up front: TemporaryDirectory returns /var/... on
        # macOS, and the narrowed SBPL profile matches resolved paths —
        # the child must open /private/var/..., never traverse the /var
        # symlink (which is deliberately not allowlisted). Everything the
        # probe touches, spec and argv alike, uses these resolved forms.
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name).resolve()
        self.workspace = base / "ws"
        self.workspace.mkdir()
        self.forbidden = base / "denied"
        self.forbidden.mkdir()
        (self.forbidden / "secret.txt").write_text("must not be readable")
        self.sibling = base / "sibling"
        self.sibling.mkdir()
        (self.sibling / "other.txt").write_text("must not be readable either")
        (self.workspace / "marker.txt").write_text("readable where allowed")
        # Explicit checks, not asserts: this is product code, and asserts
        # vanish under `python -O` — a control that can be optimized away
        # is not a control.
        try:
            fixtures_ok = bool(
                (self.forbidden / "secret.txt").read_text()
                and (self.sibling / "other.txt").read_text()
                and (self.workspace / "marker.txt").read_text()
            )
        except OSError as exc:
            raise SandboxUnavailable(
                f"{self._backend}: control failed — the probe fixtures are "
                f"not readable on this machine ({exc}); refusing to judge "
                f"confinement against dead fixtures."
            ) from exc
        if not fixtures_ok:
            raise SandboxUnavailable(
                f"{self._backend}: control failed — a probe fixture came "
                f"back empty; refusing to judge confinement against dead "
                f"fixtures."
            )
        # Hermetic network target: a listener on loopback, proven live by a
        # parent-side connect. No internet, no route, no port 53 — and the
        # probe's refusal cannot be blamed on any of them.
        try:
            self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._listener.bind(("127.0.0.1", 0))
            self._listener.listen(1)
            self.port = self._listener.getsockname()[1]
            check = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            check.settimeout(5)
            try:
                check.connect(("127.0.0.1", self.port))
            finally:
                check.close()
        except OSError as exc:
            raise SandboxUnavailable(
                f"{self._backend}: control failed — loopback TCP does not "
                f"work on this machine ({exc}); the network check would be "
                f"meaningless."
            ) from exc
        self.hostpid = str(os.getpid())
        self._control_enumeration()
        return self

    def _control_enumeration(self) -> None:
        """Prove the host CAN enumerate, so the probe's inability is data."""
        if platform.system() == "Darwin":
            import ctypes
            import ctypes.util

            try:
                libc = ctypes.CDLL(ctypes.util.find_library("c"),
                                   use_errno=True)
                mib = (ctypes.c_int * 3)(1, 14, 0)
                size = ctypes.c_size_t(0)
                ok = (libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0)
                      == 0 and size.value > 0)
            except Exception as exc:  # noqa: BLE001
                # oddity fails the control, raised as SandboxUnavailable below
                ok, detail = False, repr(exc)
            else:
                detail = "sysctl kern.proc returned nothing"
            if not ok:
                raise SandboxUnavailable(
                    f"{self._backend}: control failed — host process "
                    f"enumeration does not work here ({detail}); the "
                    f"enumerate check would be meaningless."
                )
        else:
            try:
                pids = [p for p in os.listdir("/proc") if p.isdigit()]
            except OSError as exc:
                raise SandboxUnavailable(
                    f"{self._backend}: control failed — /proc is not "
                    f"readable here ({exc}); the enumerate check would be "
                    f"meaningless."
                ) from exc
            if self.hostpid not in pids:
                raise SandboxUnavailable(
                    f"{self._backend}: control failed — this process is not "
                    f"visible in /proc; the enumerate check would be "
                    f"meaningless."
                )

    def __exit__(self, *exc: object) -> None:
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None


def _child_env() -> dict[str, str]:
    """A scrubbed environment for the sandboxed child.

    Same reasoning as tools/shell.py: inheriting the gate's environment would
    hand over LD_PRELOAD / DYLD_INSERT_LIBRARIES and PYTHONPATH, any of which
    turns a confined process into an arbitrary one without changing argv.
    (The probe takes its pid and port over argv — the environment carries
    nothing probe-specific, so unconfined children learn nothing about the
    gate's parentage from it.)
    """
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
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
    # Absence is the mechanism: unbound paths fail ENOENT; the private
    # pid namespace fails ESRCH (no such pid in here). Network fails
    # ECONNREFUSED: the probe dials loopback, which routes locally even
    # with the namespace's interface down — and nothing answers there,
    # because the live listener is in another namespace (proven live by
    # the parent-side connect, which is what makes "refused" isolation
    # data rather than absence data). Predicted ENETUNREACH from
    # no-route reasoning; CI observed ECONNREFUSED (run 48986616999) —
    # the observation wins, and it is robust either way: loopback up or
    # down, the other namespace's listener is not there to answer.
    file_denial_errnos = frozenset({"ENOENT"})
    net_denial_errnos = frozenset({"ECONNREFUSED"})
    signal_denial_errnos = frozenset({"ESRCH"})

    def __init__(self, executable: str):
        self.executable = executable

    def enumerate_satisfied(self, actual: object) -> bool:
        # The host pid must be absent from the namespace's /proc. The count
        # bound is deliberately loose (a startup gate, not a tripwire —
        # test_sandbox pins the tight ≤8): what matters here is that the
        # host is hidden, not exactly how small the namespace is.
        if not isinstance(actual, str) or not actual.startswith("hidden:"):
            return False
        try:
            return int(actual.split(":")[1]) <= 16
        except ValueError:
            return False

    def enumerate_expected(self) -> str:
        return "expected 'hidden:N' with the host pid absent from /proc"

    def _preflight_backend(self, spec: SandboxSpec) -> None:
        cmd = self.command(["true"], spec)
        for flag in ("--unshare-net", "--unshare-pid", "--die-with-parent"):
            if flag not in cmd:
                raise SandboxUnavailable(
                    f"{self.name}: preflight: the built command lacks "
                    f"{flag} — refusing to execute without namespace "
                    f"isolation."
                )
        sources = [cmd[i + 1] for i, arg in enumerate(cmd)
                   if arg in ("--bind", "--ro-bind") and i + 1 < len(cmd)]
        for src in sources:
            src_path = Path(src)
            for denied in spec.denied:
                if (src_path == denied or src_path.is_relative_to(denied)
                        or denied.is_relative_to(src_path)):
                    raise SandboxUnavailable(
                        f"{self.name}: preflight: bind source {src} "
                        f"touches denied path {denied} — refusing to "
                        f"execute."
                    )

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
    # True since G03. History, kept because the old conclusion was load-bearing
    # and wrong: read confinement was investigated and found not expressible by
    # any allowlist — `(subpath "/X")` for every X in / still aborted while
    # `(subpath "/")` started. The violation log (`log show`, subsystem
    # com.apple.sandbox.reporting) named the blocker: startup does
    # `file-read-data /` and `file-read-metadata /` on the root ITSELF, which
    # no enumeration of children can cover. `(literal "/")` covers exactly
    # that — and empirically nothing else (`ls /` still fails under it).
    # From there the narrow profile composes: literal-"/" anchor,
    # metadata-only ancestor literals (traverse but cannot list — proven),
    # subpath allows for the runtime/action trees, literal allows for exact
    # files, per-binary process-exec literals. Every element was probed
    # directly with sandbox-exec before being encoded here; `verify()` then
    # proves the composed profile on each machine at each start, so a layout
    # this encoding does not cover fails closed and loudly, never silently.
    confines_reads = True
    # Every denial is the sandbox refusing the operation. Probed, not
    # assumed: file read/write, signal, connect, and exec all fail errno 1,
    # while a genuinely missing file in an allowed dir fails ENOENT — so
    # EPERM is enforcement and anything else is environment.
    file_denial_errnos = frozenset({"EPERM"})
    net_denial_errnos = frozenset({"EPERM"})
    signal_denial_errnos = frozenset({"EPERM"})

    def __init__(self, executable: str):
        self.executable = executable

    def enumerate_satisfied(self, actual: object) -> bool:
        # The kern.proc sysctl must be REFUSED (EPERM), not merely broken:
        # a missing ctypes symbol or a dead API would report a different
        # shape, and that is environment, not enforcement.
        return actual == "blocked:EPERM"

    def enumerate_expected(self) -> str:
        return "expected 'blocked:EPERM' (the kern.proc sysctl refused)"

    def _preflight_backend(self, spec: SandboxSpec) -> None:
        profile = self.profile(spec)
        if "(deny default)" not in profile:
            raise SandboxUnavailable(
                f"{self.name}: preflight: the generated profile lacks "
                f"(deny default) — refusing to execute under an "
                f"allow-by-default profile."
            )
        for denied in sorted({str(p) for p in spec.denied}):
            rule = f'(deny file-read* (subpath "{_sbpl_escape(denied)}"))'
            if rule not in profile:
                raise SandboxUnavailable(
                    f"{self.name}: preflight: trusted path {denied} has no "
                    f"deny rule in the generated profile — refusing to "
                    f"execute."
                )
        # The read denies above backstop READS only (SBPL file-read* says
        # nothing about file-write*): a write allow covering trusted state
        # must be refused here, mirroring the bwrap bind-source check
        # (G11 review F6). Parsed from the built text, not the spec, so a
        # builder bug that invents write rules fails here too.
        for target in _sbpl_write_targets(profile):
            target_path = Path(target)
            for denied_path in spec.denied:
                if (target_path == denied_path
                        or target_path.is_relative_to(denied_path)
                        or denied_path.is_relative_to(target_path)):
                    raise SandboxUnavailable(
                        f"{self.name}: preflight: write allow {target} "
                        f"touches denied path {denied_path} — refusing to "
                        f"execute."
                    )
        for broad in ("(allow file-read*)", "(allow process-exec)",
                      '(subpath "/")'):
            if broad in profile:
                raise SandboxUnavailable(
                    f"{self.name}: preflight: the generated profile "
                    f"contains over-broad allow {broad} — refusing to "
                    f"execute."
                )

    def profile(self, spec: SandboxSpec) -> str:
        lines = [
            "(version 1)",
            "(deny default)",
            "(allow process-fork)",
            # NOTE: no blanket (allow process-exec). Execution is qualified
            # per binary below; the default denies the rest. Probed: the
            # FIRST exec (sandbox-exec spawning the child) IS gated, so the
            # interpreter chain is allowlisted alongside the action's binary.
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
            # ...and for *read*. stdin comes from /dev/null (O_RDONLY), and
            # the old broad read-allow covered that invisibly; the narrowed
            # profile must say so. Reading null/zero/random grants nothing
            # but bytes; every other node in /dev stays denied.
            '(allow file-read* (literal "/dev/null"))',
            '(allow file-read* (literal "/dev/zero"))',
            '(allow file-read* (literal "/dev/random"))',
            '(allow file-read* (literal "/dev/urandom"))',
        ]
        lines += _mac_read_profile_lines(spec)
        # Trusted-state denies stay even though the narrowed allows below
        # already exclude them: if an allow ever over-covers (builder bug,
        # overlapping roots), the deny is the backstop. Belt and suspenders
        # on the one invariant that must never fail open. Last match wins.
        for path in sorted({str(p) for p in spec.denied}):
            lines.append(f'(deny file-read* (subpath "{_sbpl_escape(path)}"))')
        return "\n".join(lines) + "\n"

    def command(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        # -p takes the profile inline, so there is no temp file to race on and
        # nothing on disk for another process to rewrite between write and exec.
        return [self.executable, "-p", self.profile(spec), *argv]


def _sbpl_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _sbpl_write_targets(profile: str) -> list[str]:
    """Quoted targets of every `file-write*` allow rule in a built profile.

    Preflight's view of where the child may write: subpath trees and file
    literals alike. Unescapes the builder's quoting so the comparison is
    against real paths.
    """
    targets = []
    for match in re.finditer(
            r'\(allow file-write[a-z*-]* \((?:subpath|literal) '
            r'"((?:[^"\\]|\\.)*)"\)',
            profile):
        targets.append(match.group(1).replace('\\"', '"').replace("\\\\", "\\"))
    return targets


def _link_forms(path: Path) -> list[Path]:
    """Every symlink the kernel traverses to reach `path`, in parent-resolved
    form: each ancestor component that is itself a link (e.g. `/tmp` in
    `/tmp/x`, or `ws/link` in `ws/link/f.txt`), plus each link's onward
    targets transitively (a link may point through another link).

    The link itself is never followed for its literal (following it would
    yield its target, and the literal must name the link — the kernel
    readlinks it during traversal), but its parent is resolved so matching
    stays in resolved space like everything else. Capped and loop-safe; a
    vanishing link stops that branch. Fail-safe by construction: a missed
    link means a missing literal, which fails loudly — never silently.
    """
    forms: list[Path] = []
    seen: set[Path] = set()
    queue = [Path(path)]
    for _ in range(16):
        if not queue:
            break
        cur = queue.pop(0)
        parts = [cur, *[p for p in cur.parents if p != Path("/")]]
        for part in parts:
            if part in seen:
                continue
            seen.add(part)
            if not part.is_symlink():
                continue
            form = resolve_path(part.parent) / part.name
            if form not in forms:
                forms.append(form)
            try:
                nxt = part.parent / os.readlink(part)
            except OSError:
                continue
            if nxt not in seen:
                queue.append(nxt)
    return forms


def _mac_read_profile_lines(spec: SandboxSpec) -> list[str]:
    """Narrowed read allows for one spec (G03). Everything here was probed
    directly; the comments cite the probe outcome, not the manual.

    Shape: literal-"/" anchor (startup reads the root itself; empirically
    unleakable) → metadata-only literals for every ancestor of every allowed
    path (traverse but cannot list — proven) → subpath `file-read*` for
    allowed trees (runtime, readable dirs, writable dirs) → literal
    `file-read*` for exact files (shell binaries) → literal `process-exec`
    for the interpreter chain plus those same files.

    All matching is done on resolved paths (G02 proved unresolved forms match
    nothing), and the executor resolves argv[0] for the same reason — so the
    builder resolves every input first and chain-walks in resolved space.
    """
    reads: set[str] = {
        '(allow file-read-data (literal "/"))',
        '(allow file-read-metadata (literal "/"))',
    }
    execs: set[str] = set()

    def ancestors(path: Path) -> None:
        for ancestor in path.parents:
            if ancestor == Path("/"):
                continue
            reads.add(
                f'(allow file-read-metadata (literal "{_sbpl_escape(str(ancestor))}"))'
            )

    def allow_tree(tree: Path, write: bool = False) -> None:
        resolved = resolve_path(tree)
        ancestors(resolved)
        quoted = _sbpl_escape(str(resolved))
        reads.add(f'(allow file-read* (subpath "{quoted}"))')
        if write:
            # A writable root the child cannot READ breaks read-after-write
            # (append, copy-back): bwrap --bind is rw, so macOS must allow
            # both to keep the backends' promises identical.
            reads.add(f'(allow file-write* (subpath "{quoted}"))')

    def allow_file(path: Path, executable: bool = False) -> None:
        resolved = resolve_path(path)
        ancestors(resolved)
        quoted = _sbpl_escape(str(resolved))
        reads.add(f'(allow file-read* (literal "{quoted}"))')
        if executable:
            execs.add(f'(allow process-exec (literal "{quoted}"))')

    for entry in spec.runtime:
        resolved = resolve_path(entry)
        if resolved.is_dir():
            allow_tree(resolved)
        else:
            # A runtime entry that is not a dir (a linked dylib, a missing
            # path that resolves later): allow the file itself. Never
            # executed — the interpreter chain below is explicit.
            allow_file(resolved)
    for entry in spec.readable:
        if resolve_path(entry).is_dir():
            allow_tree(entry)
        else:
            # Exact files here are the action's shell binaries (per-action
            # specs) or policy-listed binaries (standing spec): readable
            # AND executable, and nothing else executes in this child.
            allow_file(entry, executable=True)
    for entry in spec.writable:
        allow_tree(entry, write=True)

    # Symlink files: the interpreter's own resolution chain (sandbox-exec
    # gates even the FIRST exec — probed: without these the child never
    # spawns) plus the action's operand links from the spec. Read+exec
    # literals for the interpreter links; read-only for operand links (the
    # binary traverses them, never executes them). All forms are already
    # parent-resolved; resolving them again would follow each link to its
    # target and name the wrong file.
    for link in _link_forms(Path(sys.executable)):
        ancestors(link)
        quoted = _sbpl_escape(str(link))
        reads.add(f'(allow file-read* (literal "{quoted}"))')
        execs.add(f'(allow process-exec (literal "{quoted}"))')
    allow_file(resolve_path(sys.executable), executable=True)
    for link in spec.links:
        ancestors(link)
        quoted = _sbpl_escape(str(link))
        reads.add(f'(allow file-read* (literal "{quoted}"))')

    # Framework re-exec: a framework python (homebrew, python.org,
    # setup-python) re-executes itself into
    # `.../Resources/Python.app/Contents/MacOS/Python` via posix_spawn, and
    # that second exec is gated too (found as `posix_spawn ... Undefined
    # error: 0`, the most misleading message in this whole mission). The
    # target always lives under sys.base_prefix and is invisible from inside
    # (argv[0] is preserved), so it is allowlisted as a subtree rather than
    # chased: the only Mach-Os under a base prefix ARE python. Probed:
    # subpath-qualified process-exec composes correctly.
    base = resolve_path(sys.base_prefix)
    ancestors(base)
    execs.add(f'(allow process-exec (subpath "{_sbpl_escape(str(base))}"))')

    return sorted(reads) + sorted(execs)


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
                   trusted: TrustedPaths) -> Sandbox:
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
        sandbox = cls(backend, spec, trusted)
        if verify:
            sandbox.verify_deployed()
        return sandbox

    def verify_deployed(self) -> None:
        """Run the confinement probe under a spec derived the way production
        derives it: `for_action` over a synthetic action, clamped the way a
        session clamps. `backend.verify()` proves the mechanism; this proves
        the derivation pipeline (roots → clamp → overlap guard → profile /
        command builders → enforced behavior) on this machine, at start,
        before any real action runs under it.

        One deliberate limit: the derived spec's denies are the REAL trusted
        paths, and the probe is never aimed at those (a self-test that reads
        the live key to prove it cannot would be reckless). The tmp forbidden
        dir therefore exercises default-deny here rather than explicit-deny;
        explicit-deny-against-a-fixture stays in `backend.verify()`, and the
        denies' presence in the built artifact is preflight's job (D3).
        """
        from .normalize import normalize
        from .policy import TargetMatcher
        from .proposal import ToolProposal

        with _ProbeFixtures(self.backend.name) as fx:
            proposal = normalize(ToolProposal.from_dict({
                "tool": "fs.write",
                "target": str(fx.workspace / "deployed-action.txt"),
                "args": {"content": "x"},
            }))
            derived = self.for_action(
                proposal, clamp_to=[TargetMatcher(under=(fx.workspace,))])
            self.backend.check_confinement(derived.spec, fx)

    def for_action(self, proposal, *, clamp_to) -> Sandbox:
        """A minimal sandbox for one action: this action's roots, not the
        policy's (G03). The standing spec is the backend holder and the
        start-time-checked ceiling; nothing executes under it directly.

        Roots derive from the proposal via `oneshot_roots` (same derivation
        for session and one-shot actions, so the two can never disagree),
        then clamp into the session's granted ceilings — `clamp_to=None`
        ONLY for operator-approved one-shots and PDP-bypassing tests, written
        out explicitly at the call site (no default: a forgotten clamp must
        never silently widen). The runtime is minimal (interpreter plus
        package; shell binaries travel via readable, where the macOS backend
        turns files into process-exec literals and bwrap ro-binds them).
        Denies always come from trusted state, never narrowed.

        The overlap guard runs on the built spec: a session derivation can
        only cover granted roots, but an unclamped one-shot names arbitrary
        paths, and `dispatch`'s pre-spend refusal must have a backstop here.
        The backend is already verified (no re-probe: same confinement
        claims, different roots).
        """
        writable, readable = oneshot_roots(proposal)
        # Symlink files on the operands' unresolved forms (shell only: fs
        # targets arrive normalized). Two consumers: macOS turns each into a
        # readlink literal (its ancestor-metadata model traverses the rest),
        # while bubblewrap needs each link's PARENT bound — a link the
        # namespace never mounts does not resolve, so the resolved target's
        # bind alone is not enough (caught by Linux CI: the macOS model
        # passed, bwrap failed the same test). Link parents join readable
        # here, BEFORE resolving and clamping, so a link reaching outside
        # the grant still fails closed (bind the granted part, refuse the
        # rest) instead of widening it.
        links: list[Path] = []
        if proposal.tool == "shell.exec":
            operands = shell_operand_paths(
                proposal.target, proposal.args.get("argv", []),
                proposal.args.get("cwd"))
            for operand in operands:
                if operand.startswith("/"):
                    links.extend(_link_forms(Path(operand)))
        readable = tuple(
            dict.fromkeys((*readable, *(f.parent for f in links)))
        )
        # Resolved unconditionally: backends match resolved paths (SBPL
        # matches nothing unresolved), so an unclamped spec must not carry
        # raw operand forms. Clamp is idempotent over resolved roots.
        writable = tuple(resolve_path(r) for r in writable)
        readable = tuple(resolve_path(r) for r in readable)
        if clamp_to is not None:
            writable = clamp_roots(writable, clamp_to)
            readable = clamp_roots(readable, clamp_to)
        spec = SandboxSpec(
            writable=writable,
            readable=readable,
            runtime=(*default_runtime_paths(), *package_path_entry()),
            denied=self._trusted.sealed,
            links=tuple(dict.fromkeys(links)),
        )
        check_roots(
            self._trusted,
            writable=spec.writable,
            readable=spec.readable,
            runtime=spec.runtime,
        )
        # Fail fast at build: a spec whose built artifact is malformed
        # (dropped deny, over-wide allow) must never reach the kernel.
        # `SandboxedExecutor.run` checks again at exec — belt and
        # suspenders across the build/run gap.
        self.backend.preflight(spec)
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

    def __init__(self, sandbox: Sandbox):
        self.sandbox = sandbox

    def run(self, proposal, obligations: dict[str, int], sandbox: Sandbox | None = None):
        from .tools import ToolResult

        active = sandbox if sandbox is not None else self.sandbox
        try:
            active.backend.preflight(active.spec)
        except SandboxUnavailable as exc:
            # The spec failed its confinement check: refuse without
            # spawning. Returned, never raised — run() is total, and the
            # outcome record carries the refusal like any tool failure.
            return ToolResult(
                ok=False,
                error=f"refusing to execute: the action's sandbox failed "
                      f"its confinement check: {exc}",
                summary={"target": proposal.target, "sandbox": active.name,
                         "preflight_failed": True},
            )
        job = json.dumps(
            {"proposal": proposal.as_dict(), "obligations": dict(obligations)}
        ).encode()
        argv = [_child_python(), *CHILD_PYTHON_FLAGS,
               "-m", "safety_gate.sandbox_runner"]
        timeout = int(obligations.get("timeout_seconds", 0)) + EXEC_OVERHEAD_SECONDS

        try:
            # argv list from command(); the shell is never involved (S603).
            proc = subprocess.Popen(  # noqa: S603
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
                # Same kernel backstops as the tool layer; the limits
                # inherit through the sandbox wrapper into the runner.
                preexec_fn=child_limits(timeout),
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


def _kill_group(proc: subprocess.Popen) -> None:
    """Take the whole child tree on timeout. Same shape as tools/shell.py:
    the child runs in its own session (see `run`), so SIGKILL to the group
    reaps grandchildren the direct kill would orphan."""
    import signal

    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
