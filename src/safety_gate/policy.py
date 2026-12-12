"""The policy ceiling: what may *ever* be granted, in this deployment.

Deliberately inert. A rule is data — a tool name, a target matcher, and a few
numeric argument bounds. There are no expressions, no callables, no embedded
regex, and no way to express "allow everything". All interpretation lives in
`pdp.evaluate`, which is a pure function over these values.

That split is the point. A flat YAML allowlist is only a defensible v0 choice
if the YAML stays dumb; the moment logic leaks into the config, the eventual
migration to a real policy engine (P1) stops being mechanical. It also keeps
the file reviewable by a human who is not going to read the evaluator.

Note on layering: this file is the *ceiling*, not the grant. A session holds a
capability token carrying its own, narrower scope. An action must satisfy both.
Policy alone never authorizes anything.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# Argument-constraint keys the evaluator understands, per tool. Anything else
# in a rule's `args:` is a load-time error rather than a silently ignored key —
# a constraint you thought you wrote but that does nothing is worse than none.
ARG_CONSTRAINTS: dict[str, set[str]] = {
    "fs.read": {"max_bytes"},
    "fs.write": {"max_bytes"},
    "shell.exec": {"max_argv", "timeout_seconds"},
}

KNOWN_TOOLS = frozenset(ARG_CONSTRAINTS)

# Binaries that hand back a general-purpose execution primitive. Allowlisting
# any of these makes the allowlist decorative: `bash -c ...` reaches every
# other binary on the box, and `env`/`xargs` are just indirection on the same
# problem. Refused at load time so the mistake cannot be made quietly.
INTERPRETER_BINARIES = frozenset(
    {
        "bash", "sh", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
        "python", "python2", "python3", "perl", "ruby", "node", "deno", "bun",
        "env", "xargs", "eval", "nice", "nohup", "timeout", "setsid",
        "awk", "gawk", "find", "sudo", "doas", "ssh", "docker",
    }
)

DEFAULT_SESSION_TTL = 900
DEFAULT_ESCALATION_TTL = 300
MAX_SESSION_TTL = 3600
MAX_ESCALATION_TTL = 900

# Per-session execution budgets (G06): a cap on actions bounds audit growth
# (~1KB/action) and file count (no mkdir tool, but empty writes create);
# a cap on written bytes bounds workspace growth. Defaults are generous
# (real sessions use hundreds of actions and megabytes); tune via
# `defaults:` — an explicit huge value is the operator's choice.
DEFAULT_MAX_ACTIONS_PER_SESSION = 10_000
DEFAULT_MAX_WRITE_BYTES_PER_SESSION = 256 * 1024 * 1024

_VERSION_SUFFIX = re.compile(r"[\d.]+$")


def strip_version_suffix(name: str) -> str:
    """`python3.11` -> `python`. Shared by the loader and the PDP's
    escalation floor so the two can never disagree about what counts as an
    interpreter: a name the loader accepts but the floor refuses (or vice
    versa) is a reviewability hole either way."""
    return _VERSION_SUFFIX.sub("", name)


def is_interpreter_binary(name: str) -> bool:
    return name in INTERPRETER_BINARIES or strip_version_suffix(name) in INTERPRETER_BINARIES


class PolicyError(Exception):
    """Raised at load time. Never caught into an allow — a policy that will
    not load means the gate does not start."""


@dataclass(frozen=True)
class TargetMatcher:
    """How a rule or a scope entry names the resources it covers.

    exact: the normalized target must equal one of these strings.
    under: the normalized target must be a path inside one of these dirs.

    Both are evaluated against the *normalized* target (absolute, symlinks
    resolved) rather than the string the model emitted, so `../` and symlink
    escapes are resolved before matching rather than after.
    """

    exact: frozenset[str] = frozenset()
    under: tuple[Path, ...] = ()

    def matches(self, normalized_target: str) -> bool:
        if normalized_target in self.exact:
            return True
        if not self.under:
            return False
        try:
            candidate = Path(normalized_target)
        except (TypeError, ValueError):
            return False
        if not candidate.is_absolute():
            return False
        for root in self.under:
            # is_relative_to, not startswith: "/srv/workspace-evil" must not
            # match the root "/srv/workspace".
            if candidate.is_relative_to(root):
                return True
        return False

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.exact:
            out["exact"] = sorted(self.exact)
        if self.under:
            out["under"] = [str(p) for p in self.under]
        return out

    @classmethod
    def from_dict(cls, raw: Any, where: str) -> "TargetMatcher":
        if not isinstance(raw, dict):
            raise PolicyError(f"{where}: target must be a mapping")
        unknown = set(raw) - {"exact", "under"}
        if unknown:
            raise PolicyError(f"{where}: unknown target keys {sorted(unknown)}")

        exact = _str_list(raw.get("exact", []), f"{where}.exact")
        under_raw = _str_list(raw.get("under", []), f"{where}.under")
        if not exact and not under_raw:
            raise PolicyError(f"{where}: target must list at least one of exact/under")

        for value in list(exact) + list(under_raw):
            if "*" in value or "?" in value:
                raise PolicyError(
                    f"{where}: wildcards are not supported ({value!r}); "
                    "list targets explicitly or use `under` for a directory"
                )

        under: list[Path] = []
        for value in under_raw:
            path = Path(value)
            if not path.is_absolute():
                raise PolicyError(
                    f"{where}.under: {value!r} must be an absolute path — a "
                    "relative root would resolve differently per process cwd"
                )
            # resolve() so the configured root is compared in the same space as
            # the normalized target; otherwise a symlinked root never matches.
            under.append(path.resolve())

        return cls(exact=frozenset(exact), under=tuple(under))


@dataclass(frozen=True)
class Rule:
    id: str
    tool: str
    target: TargetMatcher
    args: dict[str, int]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "target": self.target.as_dict(),
            "args": dict(self.args),
        }


@dataclass(frozen=True)
class Policy:
    version: int
    rules: tuple[Rule, ...]
    session_ttl_seconds: int
    escalation_ttl_seconds: int
    max_actions_per_session: int = DEFAULT_MAX_ACTIONS_PER_SESSION
    max_write_bytes_per_session: int = DEFAULT_MAX_WRITE_BYTES_PER_SESSION
    source: Path | None = None

    def rules_for(self, tool: str) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.tool == tool)

    def rule_by_id(self, rule_id: str) -> Rule | None:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None


def _str_list(raw: Any, where: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raise PolicyError(f"{where}: expected a list, got a bare string {raw!r}")
    if not isinstance(raw, list):
        raise PolicyError(f"{where}: expected a list")
    for item in raw:
        if not isinstance(item, str) or not item:
            raise PolicyError(f"{where}: entries must be non-empty strings")
    return list(raw)


def _positive_int(raw: Any, where: str, maximum: int | None = None) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise PolicyError(f"{where}: expected an integer")
    if raw <= 0:
        raise PolicyError(f"{where}: must be positive")
    if maximum is not None and raw > maximum:
        raise PolicyError(f"{where}: exceeds the permitted maximum of {maximum}")
    return raw


def _check_case(path: Path, where: str) -> None:
    """Refuse a configured path whose case does not match the filesystem.

    Matching is case-sensitive; macOS filesystems usually are not. A root
    written `/Srv/Work` when the disk says `/srv/work` can therefore never
    match — fail-closed, but silently useless, and the operator's mental
    model ("this rule covers the workspace") is wrong in the one direction
    that matters. Catch it at load, where the fix is one edit. Skipped when
    the parent cannot be listed: a not-yet-existing path fails closed at
    match time anyway.
    """
    try:
        entries = os.listdir(path.parent)
    except OSError:
        return
    if path.name not in entries and path.name.casefold() in (
        e.casefold() for e in entries
    ):
        actual = next(e for e in entries if e.casefold() == path.name.casefold())
        raise PolicyError(
            f"{where}: {str(path)!r} differs in case from the on-disk "
            f"{str(path.parent / actual)!r} — path matching is case-sensitive "
            "and this entry would never match. Write it exactly as the "
            "filesystem reports it."
        )


def _parse_rule(raw: Any, index: int) -> Rule:
    where = f"rules[{index}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: must be a mapping")
    unknown = set(raw) - {"id", "tool", "target", "args"}
    if unknown:
        raise PolicyError(f"{where}: unknown keys {sorted(unknown)}")

    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not rule_id:
        raise PolicyError(f"{where}.id: must be a non-empty string")

    tool = raw.get("tool")
    if tool not in KNOWN_TOOLS:
        raise PolicyError(
            f"{where}.tool: unknown tool {tool!r}; known tools are "
            f"{sorted(KNOWN_TOOLS)}"
        )

    target = TargetMatcher.from_dict(raw.get("target"), f"{where}.target")
    for root in target.under:
        _check_case(root, f"{where}.target.under")
    for binary in target.exact:
        _check_case(Path(binary), f"{where}.target.exact")

    if tool == "shell.exec":
        for binary in sorted(target.exact):
            name = Path(binary).name
            if is_interpreter_binary(name):
                raise PolicyError(
                    f"{where}.target: {binary!r} is a general-purpose "
                    "interpreter. Allowlisting it grants every other binary on "
                    "the host, which defeats the allowlist."
                )
            if not Path(binary).is_absolute():
                raise PolicyError(
                    f"{where}.target: {binary!r} must be an absolute path — a "
                    "bare name is resolved through PATH, which the model's "
                    "environment must not get to influence."
                )
        if target.under:
            raise PolicyError(
                f"{where}.target: shell.exec must use `exact`; a directory of "
                "permitted binaries is an allowlist you cannot review."
            )

    args_raw = raw.get("args") or {}
    if not isinstance(args_raw, dict):
        raise PolicyError(f"{where}.args: must be a mapping")
    permitted = ARG_CONSTRAINTS[tool]
    unknown_args = set(args_raw) - permitted
    if unknown_args:
        raise PolicyError(
            f"{where}.args: unknown constraint(s) {sorted(unknown_args)} for "
            f"{tool}; permitted: {sorted(permitted)}"
        )
    args = {k: _positive_int(v, f"{where}.args.{k}") for k, v in args_raw.items()}

    return Rule(id=rule_id, tool=tool, target=target, args=args)


def load_policy(path: str | Path) -> Policy:
    """Parse and validate. Any problem is fatal — the gate does not start on a
    policy it only partly understands."""
    path = Path(path)
    # Integrity before parsing: the ceiling must not be writable by anyone but
    # its owner, or any local user can escalate every agent on the box. Checked
    # at every load (init writes 0644 via umask; a later chmod is refused).
    # Ownership beyond that is deliberately NOT checked: a root-owned
    # read-only policy is a legitimate hardened setup, and refusing it would
    # push operators toward policies the gate uid can rewrite.
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except OSError as exc:
        raise PolicyError(f"cannot stat policy file {path}: {exc}") from exc
    if mode & 0o022:
        raise PolicyError(
            f"policy file {path} is group/other-writable (mode {mode:04o}): "
            "any local user could rewrite the ceiling. chmod it to 0644 or "
            "tighter and re-run."
        )
    try:
        raw = yaml.safe_load(path.read_text())
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file is not valid YAML: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        # Unreadable or non-UTF8 bytes: fatal like any other policy
        # problem, and as a PolicyError like them — never a bare codec
        # or permission traceback out of startup.
        raise PolicyError(f"cannot read policy file {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise PolicyError("policy file must contain a mapping at the top level")
    unknown = set(raw) - {"version", "defaults", "rules"}
    if unknown:
        raise PolicyError(f"unknown top-level keys {sorted(unknown)}")

    version = raw.get("version")
    if version != 1:
        raise PolicyError(f"unsupported policy version {version!r}; expected 1")

    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise PolicyError("defaults: must be a mapping")
    unknown = set(defaults) - {
        "session_ttl_seconds", "escalation_ttl_seconds",
        "max_actions_per_session", "max_write_bytes_per_session",
    }
    if unknown:
        raise PolicyError(f"defaults: unknown keys {sorted(unknown)}")

    session_ttl = _positive_int(
        defaults.get("session_ttl_seconds", DEFAULT_SESSION_TTL),
        "defaults.session_ttl_seconds",
        MAX_SESSION_TTL,
    )
    escalation_ttl = _positive_int(
        defaults.get("escalation_ttl_seconds", DEFAULT_ESCALATION_TTL),
        "defaults.escalation_ttl_seconds",
        MAX_ESCALATION_TTL,
    )
    max_actions = _positive_int(
        defaults.get("max_actions_per_session", DEFAULT_MAX_ACTIONS_PER_SESSION),
        "defaults.max_actions_per_session",
    )
    max_write_bytes = _positive_int(
        defaults.get("max_write_bytes_per_session",
                     DEFAULT_MAX_WRITE_BYTES_PER_SESSION),
        "defaults.max_write_bytes_per_session",
    )

    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise PolicyError("rules: must be a non-empty list")

    rules = [_parse_rule(r, i) for i, r in enumerate(rules_raw)]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise PolicyError(f"duplicate rule id {rule.id!r}")
        seen.add(rule.id)

    return Policy(
        version=version,
        rules=tuple(rules),
        session_ttl_seconds=session_ttl,
        escalation_ttl_seconds=escalation_ttl,
        max_actions_per_session=max_actions,
        max_write_bytes_per_session=max_write_bytes,
        source=path,
    )
