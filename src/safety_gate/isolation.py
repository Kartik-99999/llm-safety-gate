"""Control-plane isolation: the gate's trusted state versus untrusted execution.

Trust domains in this deployment, and the boundary that actually separates
each pair — stated plainly, because "process separation" is routinely
oversold as "privilege isolation" and this module refuses to do that:

* Operator signing key vs everything else. The private key is read only by
  the operator CLI (`session-start`, `escalations approve`, `audit
  checkpoint`), never by the PEP, the agent, or a sandboxed child. Against
  other local uids the boundary is DAC (0600 file, 0700 dir, *verified* at
  every load, not just set at creation). Against the gate's own uid there is
  no OS boundary — a process running as the operator can read the operator's
  files, and no code in this repository changes that. The honest statement is
  that key secrecy within the operator's uid rests on the agent/child never
  being handed the bytes (import-graph tests below prove the wiring) and on
  the sandbox denying the child the paths (overlap refusal + backend denies).
  A uid-separated signing broker would be genuine privilege isolation; it is
  a documented non-goal for the CLI architecture (see the deployment guide).
* Gate state (audit log, spend ledger, revocations, escalation store,
  checkpoint) vs the sandboxed child. The boundary is the sandbox: on Linux
  the state is never bound into the mount namespace, on macOS explicit
  read-denies cover it, and on both the overlap refusal below makes binding
  it a startup error rather than a misconfiguration. Against other uids the
  boundary is DAC (0700 state dir, 0600 files).
* Policy file vs the sandboxed child. Integrity only, deliberately: the
  ceiling is not secret, so reads are permitted on both platforms, but no
  writable root may cover the file or its parent dir (replacement via rename
  needs only directory write). Against other local uids the file must not be
  group/other-writable, checked at every load.
* Agent vs executor vs child. The agent holds a token string and two object
  handles (PEP, Watcher); it never holds key material, never mints, never
  writes the log. The executor parent holds policy and log handles but no
  private key. The child holds the job. `tests/test_isolation.py` pins the
  import graph so a refactor cannot quietly rewire this.

What this module enforces, and where:

* `check_roots` — no sandbox root (policy-derived or one-shot) may overlap
  the key dir or state dir in either direction, and no *writable* root may
  cover the policy file or its parent. Called by `Sandbox.for_policy`
  (before backend detection, so the error is deterministic with or without a
  backend), by `Sandbox.for_action` (every execution's minimal spec), by
  `PolicyEnforcementPoint`.dispatch for one-shot grants (refused as
  NOT_ESCALATABLE, unspent), and by `gate escalations approve` (refused
  before prompting).
* `check_workspace_layout` — `gate init` refuses a workspace overlapping
  trusted state, since the template policy grants the workspace verbatim.
* `verify_private_key` / `verify_policy_file` — load-time permission checks.
  Creation-time modes without load-time checks are a comment, not a control:
  anyone who loosens the file later gets silence. A loosened *key* refuses to
  load (its bytes may already be copied — the operator must rotate, not just
  chmod); a loosened *directory* is repaired best-effort, because listing
  names never was the boundary and refusing to run over it would brick
  deployments for no safety gain.
"""

from __future__ import annotations

import os
import stat as stat_mod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .schemas import shell_operand_paths


class IsolationError(Exception):
    """Trusted state and untrusted execution were asked to overlap.

    Raised, never warned past: every caller either refuses to start (init,
    from_paths) or denies the action (dispatch, approve). `main()` renders it
    as a clean error, exit 2.
    """


def resolve_path(path: str | Path) -> Path:
    """Best-effort canonicalization. Never raises: a path that cannot even be
    resolved (symlink loop, vanishing parent) is compared lexically rather
    than crashing the gate — the overlap check then errs toward *more*
    refusals, since an uncanonicalized path matches nothing it should not."""
    try:
        return Path(path).resolve(strict=False)
    except (OSError, RuntimeError):
        return Path(path).absolute()


def _overlaps(a: Path, b: Path) -> bool:
    """Either path contains the other, or they are equal. Both pre-resolved."""
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


@dataclass(frozen=True)
class TrustedPaths:
    """The deployment's trusted paths, resolved once at construction.

    `keys_dir` / `state_dir` are directories (no child access at all);
    `policy_file` is a file (no child writes; reads permitted, see module
    docstring). All three come from the CLI's `--home`/`--policy`, so there is
    exactly one place where "trusted" is defined.
    """

    keys_dir: Path
    state_dir: Path
    policy_file: Path

    def __init__(self, keys_dir: str | Path, state_dir: str | Path,
                 policy_file: str | Path):
        object.__setattr__(self, "keys_dir", resolve_path(keys_dir))
        object.__setattr__(self, "state_dir", resolve_path(state_dir))
        object.__setattr__(self, "policy_file", resolve_path(policy_file))

    @property
    def sealed(self) -> tuple[Path, Path]:
        """Paths the child must not even read. The policy file is excluded on
        purpose: readability of the ceiling is permitted (see above)."""
        return (self.keys_dir, self.state_dir)


def policy_roots(policy: Any, tool: str) -> tuple[Path, ...]:
    """Sandbox roots for one tool: `under` dirs plus `exact` entries.

    Home of the logic formerly private to `sandbox._roots`. It lives here so
    the overlap checks and the spec builder share one definition of "the
    policy's roots" instead of two that can drift.
    """
    roots: set[Path] = set()
    for rule in policy.rules_for(tool):
        roots.update(rule.target.under)
        for exact in rule.target.exact:
            roots.add(Path(exact))
    return tuple(sorted(roots))


def _describe_overlap(root: Path, trusted: Path, name: str) -> str:
    if root == trusted:
        relation = "is"
    elif trusted.is_relative_to(root):
        relation = "covers"
    else:
        relation = "lies inside"
    return f"sandbox root {root} {relation} gate {name} {trusted}"


def check_roots(
    trusted: TrustedPaths,
    *,
    writable: tuple[Path, ...] = (),
    readable: tuple[Path, ...] = (),
    runtime: tuple[Path, ...] = (),
) -> None:
    """Refuse any binding that would expose trusted state to the child.

    Keys/state may not overlap *any* root: a read-only bind of the key dir
    still hands the bytes to untrusted execution, and on macOS reads are not
    confined by the allowlist at all, so the guard — not the backend — is the
    control there. The policy file may not overlap a *writable* root, and a
    writable root may not be its parent dir (rename needs only directory
    write); readable overlap is permitted, on both platforms equally.
    """
    sealed = (("signing-key directory", trusted.keys_dir),
              ("gate state directory", trusted.state_dir))
    for kind, roots in (("writable", writable), ("readable", readable),
                        ("runtime", runtime)):
        for root in roots:
            resolved = resolve_path(root)
            for name, path in sealed:
                if _overlaps(resolved, path):
                    raise IsolationError(
                        f"{_describe_overlap(resolved, path, name)} "
                        f"({kind} root). Untrusted execution must never reach "
                        "trusted state: move the deployment's --home (or the "
                        "policy root) so the two do not overlap."
                    )
    for root in writable:
        resolved = resolve_path(root)
        policy = trusted.policy_file
        # One condition covers both the file and its parent dir: a writable
        # root equal to the parent *contains* the file, so replacement via
        # rename(2) — which needs only directory write — is refused here too.
        if policy.is_relative_to(resolved):
            raise IsolationError(
                f"{_describe_overlap(resolved, policy, 'policy file')} "
                "(writable root). The child must not be able to rewrite or "
                "replace the policy ceiling: move the policy file out of "
                "every writable root."
            )


def check_policy_roots(trusted: TrustedPaths, policy: Any) -> None:
    """`check_roots` over a policy's derived roots (not the runtime entries).

    Called at init to fail fast, before the operator believes the deployment
    works. The runtime entries are machine-specific and checked at start by
    `Sandbox.for_policy` over the whole spec — as are these roots again, since
    the file can be edited after init and init-time validation alone would be
    TOCTOU."""
    check_roots(
        trusted,
        writable=policy_roots(policy, "fs.write"),
        readable=policy_roots(policy, "fs.read"),
        runtime=policy_roots(policy, "shell.exec"),
    )


def check_workspace_layout(
    *,
    keys_dir: str | Path,
    state_dir: str | Path,
    policy_file: str | Path,
    workspace: str | Path,
) -> None:
    """Refuse an `init` whose workspace overlaps trusted state.

    The template policy grants the workspace verbatim, so a workspace that
    covers the keys would become a policy root covering the keys on first
    start — refused here with the paths named, instead of failing later with
    a confusing sandbox error. A hand-written policy that narrows the roots
    still passes `for_policy`'s own check; this is strictly the init fast
    path for the common case.
    """
    trusted = TrustedPaths(keys_dir, state_dir, policy_file)
    ws = resolve_path(workspace)
    for name, path in (("signing-key directory", trusted.keys_dir),
                       ("gate state directory", trusted.state_dir)):
        if _overlaps(ws, path):
            raise IsolationError(
                f"{_describe_overlap(ws, path, name)} (workspace). The "
                "workspace is the agent's read/write area; it must not "
                "contain or sit inside trusted state."
            )
    policy = trusted.policy_file
    # `is_relative_to` covers equality and the parent-dir case (a workspace
    # equal to the policy's parent contains the policy): any of them would
    # let the child rewrite the ceiling under the template's writable grant.
    if policy.is_relative_to(ws):
        raise IsolationError(
            f"workspace {ws} contains the policy file {policy}. The template "
            "policy grants the workspace writable, which would let the child "
            "rewrite the ceiling: keep the policy file outside the workspace."
        )


def oneshot_roots(proposal: Any) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """(writable, readable) dirs a one-shot grant needs bound for one action.

    Single home of the action-root derivation: the approve-time refusal, the
    dispatch-time refusal, and `Sandbox.for_action` (every execution's
    minimal spec) all call this, so the three can never disagree about what
    a grant would bind. Semantics unchanged: only
    existing dirs are added (a missing parent fails the bind and would fail
    the tool anyway), reads bind read-only, the shell binary binds read-only.
    """
    writable: list[Path] = []
    readable: list[Path] = []

    def _existing_dir(candidate: Path) -> Path | None:
        return candidate if candidate.is_dir() else None

    if proposal.tool == "fs.read":
        parent = _existing_dir(Path(proposal.target).parent)
        if parent is not None:
            readable.append(parent)
    elif proposal.tool == "fs.write":
        parent = _existing_dir(Path(proposal.target).parent)
        if parent is not None:
            writable.append(parent)
    elif proposal.tool == "shell.exec":
        binary = Path(proposal.target)
        if binary.is_file():
            readable.append(binary)
        cwd = proposal.args.get("cwd")
        if isinstance(cwd, str):
            parent = _existing_dir(Path(cwd))
            if parent is not None:
                writable.append(parent)
        # Grammar-found paths, not raw tokens: a pattern string that looks
        # absolute (`-I /outside/x`) must not widen the binds, and an
        # equals-form path value (`--input=/x`) must not miss them. The
        # binds are exactly the paths the PDP scope-checked.
        operands = shell_operand_paths(
            proposal.target, proposal.args.get("argv", []),
            proposal.args.get("cwd"))
        for operand in operands:
            if operand.startswith("/"):
                parent = _existing_dir(Path(operand).parent)
                if parent is not None:
                    writable.append(parent)
    return tuple(writable), tuple(readable)


def clamp_roots(
    roots: tuple[Path, ...], ceilings: list[Any]
) -> tuple[Path, ...]:
    """Fit per-action roots inside the session's granted ceilings.

    The derivation names parent directories, and a parent can exceed the
    grant: an action on a scope root itself (`ls` of the granted dir) derives
    the root's parent, which may cover the whole disk. For each root: keep it
    if it sits inside a ceiling; else keep the ceilings it covers (bind the
    granted part, not the named part); else drop it — outside the grant
    entirely, so the action fails inside the child instead of escaping the
    grant. Empty ceilings (a forced test with no matching scopes) drop
    everything: fail closed.
    """
    ceiling_roots: list[Path] = []
    for matcher in ceilings:
        ceiling_roots.extend(resolve_path(u) for u in matcher.under)
        ceiling_roots.extend(resolve_path(e) for e in matcher.exact)
    out: list[Path] = []
    for root in roots:
        resolved = resolve_path(root)
        if any(resolved == c or resolved.is_relative_to(c) for c in ceiling_roots):
            out.append(resolved)
            continue
        out.extend(c for c in ceiling_roots if c.is_relative_to(resolved))
    return tuple(dict.fromkeys(out))


def check_oneshot_proposal(trusted: TrustedPaths, proposal: Any) -> None:
    """Refuse a one-shot whose execution would bind trusted state.

    Human approval cannot reach the key dir or the state dir: the operator
    already holds the key directly, so routing it through untrusted execution
    grants nothing legitimate and risks everything. Called pre-prompt at
    approve time and pre-spend at dispatch time (an out-of-band minted grant
    must not slip past the CLI check).
    """
    writable, readable = oneshot_roots(proposal)
    try:
        check_roots(trusted, writable=writable, readable=readable)
    except IsolationError as exc:
        raise IsolationError(
            f"one-shot {proposal.tool} on {proposal.target} would bind "
            f"trusted state into the child's sandbox: {exc}"
        ) from exc


def ensure_private_dir(path: str | Path) -> Path:
    """mkdir -p a gate-owned directory and best-effort chmod it 0700.

    Best-effort on the chmod is deliberate: directory modes hide names from
    other uids, but the enforcement is the 0600 file modes plus the sandbox,
    so a chmod failure (exotic filesystem, read-only mount) must not brick
    the gate. A failure leaves the pre-existing condition, never a worse one.
    """
    resolved = Path(path)
    resolved.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(resolved, 0o700)
    except OSError:
        pass
    return resolved


def ensure_regular_file(fh: Any) -> None:
    """Refuse to run a trusted-state read loop over a non-regular file.

    `open()` succeeds on devices, but line iteration over /dev/full or
    /dev/zero never terminates (no newlines, infinite NULs) — a hang
    that eats RAM until the OOM killer fires (observed: Linux CI exit
    137). fstat the OPEN fd, never the path: the check must bind to
    the file actually read. Raises OSError so dispatch-path callers
    take their existing fail-closed branch and operator-path callers
    fail loudly; a fifo that blocks at open() itself is NOT covered
    (that needs O_NONBLOCK surgery — recorded residual).
    """
    try:
        regular = stat_mod.S_ISREG(os.fstat(fh.fileno()).st_mode)
    except OSError:
        regular = False
    if not regular:
        raise OSError(f"{getattr(fh, 'name', '?')}: not a regular file")


def fsync_dir(path: str | Path) -> None:
    """Durability for a new name: fsync the containing directory so a
    create/rename survives an OS crash, not just a process one. Best-effort
    (exotic filesystems may refuse directory fds) — callers always fsync
    the file itself too, which is what covers process crashes."""
    try:
        fd = os.open(Path(path).parent, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def verify_private_key(key_file: str | Path) -> Path:
    """Refuse to load a signing key whose bytes are not owner-only.

    A group/other-readable key may already be copied — chmodding it back
    would restore the appearance of secrecy without the fact, so this
    refuses and names rotation. The error tells the operator both commands,
    in the order that matters (rotate first: the old bytes are burned).
    """
    path = Path(key_file)
    try:
        mode = stat_mod.S_IMODE(os.stat(path).st_mode)
    except OSError as exc:
        raise IsolationError(
            f"cannot stat the signing key {path}: {exc}"
        ) from exc
    if mode & 0o077:
        raise IsolationError(
            f"refusing to load signing key {path}: mode {mode:04o} grants "
            "access to group or others, so the bytes may already be copied. "
            "Run `gate keys rotate --home <this-home>` to retire this pair "
            "(or re-run `gate init --force` on a new --home) and treat any "
            "token minted by this key as compromised."
        )
    # The directory only hides names; repair it the way init creates it.
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    return path
