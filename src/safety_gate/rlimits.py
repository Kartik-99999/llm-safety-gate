"""Kernel resource backstops for child processes.

Timeouts, output caps, and byte budgets are the primary containment: they
work everywhere and the suite proves them. rlimits are the layer beneath —
kernel-enforced ceilings that hold even if userspace cleanup fails (a wedged
reap, a timeout bug, a fork bomb inside its 5 seconds). Best-effort per
limit, by design: a limit the platform refuses is skipped, never fatal,
because bricking all execution over one unsettable ceiling would trade a
backstop for an availability hole. A getrlimit-echo test guards application
on every CI platform, so a platform where nothing applies fails loudly.

The matrix (probed, not assumed — see the G06 ledger note):

- RLIMIT_CPU: both platforms. Soft kills at timeout+30 (SIGXCPU default
  terminates), hard at timeout+60. Complements the wall-clock timeout:
  hung-idle dies by wall, spinner dies by CPU.
- RLIMIT_FSIZE: both platforms (macOS probe: EFBIG). 256 MiB single-file
  ceiling. The gate's own writes are capped far below; this binds what a
  (future, schema-blessed) file-writing binary could lay down.
- RLIMIT_NPROC: both platforms (macOS probe: EAGAIN on the 2nd proc at a
  limit of 1). 512/1024: the count is uid-wide, so the cap must clear a
  busy desktop — a fork bomb still pins far below host trouble until the
  wall-clock timeout reaps it.
- RLIMIT_AS: Linux only. macOS refuses to lower it at all (probed:
  ValueError) and ignores it where set. 512 MiB comfortably holds the
  runner (~100 MiB worst with a ceiling-sized read) plus tool slack.
  The macOS memory backstops are the timeout and the streaming caps.

Stdlib-only, by design: both the executor (parent-side) and the shell
tool (child-side, import-graph constrained) use it, so it cannot import
anything from this package. The preexec closure calls setrlimit and
nothing else — async-signal-safe, no locks, no allocation games — which
is what makes it safe to run between fork and exec.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX (untested platform)
    _resource = None  # type: ignore[assignment]

MAX_ADDRESS_MB = 512
MAX_FILE_MB = 256
# NPROC counts the whole uid's processes, not the subtree — 64 would refuse
# to set (or fork-brick the child) on any busy desktop. 512/1024 stays out
# of the way of real machines while still pinning a fork bomb to a
# survivable count until the wall-clock timeout reaps it.
MAX_PROCS_SOFT = 512
MAX_PROCS_HARD = 1024
CPU_SOFT_SLACK = 30
CPU_HARD_SLACK = 60


def child_limits(timeout_seconds: int) -> Callable[[], None]:
    """A preexec_fn applying the backstop ceilings to one child tree.

    Limits inherit across exec, so setting them on the wrapper (or the
    tool process) covers the whole tree beneath it. Each limit is applied
    best-effort; see the module docstring for why a failure skips rather
    than aborts.
    """
    cpu_soft = int(timeout_seconds) + CPU_SOFT_SLACK
    cpu_hard = int(timeout_seconds) + CPU_HARD_SLACK

    def _apply() -> None:
        if _resource is None:  # pragma: no cover - non-POSIX
            return
        # AS first: on macOS the set itself raises (probed) and must not
        # take the other limits down with it — each stands alone. Hard
        # stays raisable: the forked child still carries the parent's
        # address size (a torch-loaded gate is gigabytes), and a hard cap
        # below current usage would fail the whole set. The soft cap is
        # what binds accidents; exec resets usage but keeps the limit.
        if sys.platform != "darwin":
            _try(_resource.RLIMIT_AS,
                 MAX_ADDRESS_MB * 1024 * 1024, _resource.RLIM_INFINITY)
        _try(_resource.RLIMIT_FSIZE, MAX_FILE_MB * 1024 * 1024,
             MAX_FILE_MB * 1024 * 1024)
        _try(_resource.RLIMIT_NPROC, MAX_PROCS_SOFT, MAX_PROCS_HARD)
        _try(_resource.RLIMIT_CPU, cpu_soft, cpu_hard)

    return _apply


def _try(which: int, soft: int, hard: int) -> None:
    try:
        _resource.setrlimit(which, (soft, hard))
    except (OSError, ValueError):
        pass
