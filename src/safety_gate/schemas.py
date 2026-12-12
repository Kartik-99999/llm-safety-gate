"""Typed command grammars for shell operands.

Authorizing `shell.exec` by binary alone lets an allowlisted binary read
anything its argv names — and the old fix (a path-shape heuristic over raw
argv) could not tell a flag from a path: `--data=/outside/secret` was
"resolved" under the working directory and passed, while the binary read
the absolute path (A1). A heuristic cannot know that `--data=` takes a
path, `--color=` takes an enum, and `-I` takes a glob pattern. Only a
per-command grammar knows that.

So each supported command declares its interface here: which flags exist,
what each flag's value means (path? enum? opaque string?), and what the
positionals are. The validator consumes EVERY token of argv[1:] against the
grammar — there are no unchecked tails — and sorts every path-typed value
into read-paths vs write-paths for scope matching. Unknown command,
unknown flag, malformed combination: deny. That is the whole file.

Deliberate strictness (each is deny-side, never hole-side):

- No long-flag abbreviations (`--col` for `--color`). getopt accepts
  unambiguous prefixes; we require full names. Deterministic to review;
  a binary accepting more than the schema is an availability nit, never
  a bypass.
- No `-W` long-via-short, no `--opt=value` for valueless flags, no value
  for a flag the grammar says is boolean. If the binary parses it more
  loosely than we do, the worst case is a denied legitimate call.
- Values are consumed getopt-faithfully otherwise: `--long value`,
  `--long=value`, `-s value`, `-svalue`, combined shorts (`-la`), and
  `--` terminating option parsing. Diverging from getopt in the
  permissive direction would be a hole; the strictures above all cut
  the other way.

Trust note, stated plainly: schema CORRECTNESS is load-bearing. The
framework guarantees every token is typed; only review guarantees the
types are right — that `-I`'s value is truly never opened as a path,
that no listed flag executes anything. The audit rule for every flag
admitted here: display/sort/select only, no path-valued operand unless
typed as one, no writes, no execution, no clock/network/process control.
Adding a command (or a flag) requires the adversarial battery, pinned in
`tests/test_g05_semantics.py`: equals-smuggled paths, glued-short
smuggles, bare `..` escapes, absolute escapes, unknown flags/shorts,
abbreviations, combined-shorts splitting, `--` confusion, missing values,
and boolean-with-value — each in EVERY value slot of the grammar.

The grammar intersection principle: where BSD and GNU disagree on a
flag's meaning, the flag stays out. `date -f` is the exhibit — a file
on GNU, a format string on BSD — so it cannot be typed once for both
platforms and is denied on both. `date -s` (sets the clock) is denied
for being a side effect no listing session should hold.

Known limitation, stated so a future schema author does not trip on it:
positional slots are uniformly typed — every positional of a command has
one type. A command with mixed positional kinds (`cp SRC DST`: read then
write) needs per-index positional types, which the grammar does not have
yet. No shipped command needs them; when one does, extend `Schema`
rather than working around it.

This module depends on nothing but the standard library, by design: the
PDP, the CLI, and the tests all import it, and a leaf module cannot
create an import cycle.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

SCHEMA_VERSION = 1


# ---------------------------------------------------------------- value types

@dataclass(frozen=True)
class ValueSpec:
    """What one flag value (or positional slot) means.

    kind: one of "flag" (boolean, no value), "enum", "read_path",
        "write_path", "string" (opaque: the command never opens it as a
        path — an audited claim per flag, see the trust note above).
    values: the allowed values for "enum".
    prefix: for "string", the value must start with this (date formats).
    """

    kind: str
    values: tuple[str, ...] = ()
    prefix: str | None = None


def _flag() -> ValueSpec:
    return ValueSpec("flag")


def _enum(*values: str) -> ValueSpec:
    return ValueSpec("enum", values=tuple(values))


def _read_path() -> ValueSpec:
    return ValueSpec("read_path")


def _write_path() -> ValueSpec:
    return ValueSpec("write_path")


def _string(prefix: str | None = None) -> ValueSpec:
    return ValueSpec("string", prefix=prefix)


# ------------------------------------------------------------------- schemas

@dataclass(frozen=True)
class Schema:
    """The checkable interface of one command.

    shorts/longs map flag names (without dashes) to their value specs.
    positional types every positional operand; min_positionals/
    max_positionals bound the count (None = unbounded).
    allow_dash permits a lone `-` operand (stdin convention; stdin is
    always /dev/null here, so it reads EOF — harmless).
    reads_cwd_when_bare marks commands that implicitly read `.` with no
    positional operands (ls). With no pinned cwd that read's location is
    the gate process's own directory — unreviewable, therefore denied.
    """

    name: str
    shorts: dict[str, ValueSpec] = field(default_factory=dict)
    longs: dict[str, ValueSpec] = field(default_factory=dict)
    positional: ValueSpec = field(default_factory=_read_path)
    min_positionals: int = 0
    max_positionals: int | None = None
    allow_dash: bool = False
    reads_cwd_when_bare: bool = False


def _ls_schema() -> Schema:
    # Display/sort only, audited against ls(1): all, long, human-readable,
    # time-sorted, reversed, recursive (bounded by the execution timeout),
    # numeric-ids, directory-itself (strictly less than descent), one-per-line.
    shorts = {c: _flag() for c in "althrRnd1"}
    shorts["I"] = _string()  # --ignore=PATTERN: a glob, never opened
    longs = {
        "color": _enum("always", "never", "auto"),
        "ignore": _string(),
        "help": _flag(),
        "version": _flag(),
    }
    return Schema(name="ls", shorts=shorts, longs=longs,
                  reads_cwd_when_bare=True)


def _wc_schema() -> Schema:
    shorts = {c: _flag() for c in "cmlwL"}
    longs = {
        "bytes": _flag(), "chars": _flag(), "lines": _flag(),
        "words": _flag(), "max-line-length": _flag(),
        "help": _flag(), "version": _flag(),
    }
    return Schema(name="wc", shorts=shorts, longs=longs)


def _date_schema() -> Schema:
    # The intersection, deliberately tiny: -u and -R agree on both
    # platforms; the optional format must start with `+`. Everything
    # else stays out — notably -f (file on GNU, format on BSD: cannot
    # be typed once), -d/-j (divergent or setting-adjacent), and
    # -s/--set (sets the clock).
    shorts = {"u": _flag(), "R": _flag()}
    longs = {"universal": _flag(), "rfc-email": _flag(),
             "rfc-2822": _flag(), "help": _flag(), "version": _flag()}
    return Schema(name="date", shorts=shorts, longs=longs,
                  positional=_string(prefix="+"), max_positionals=1)


def _cat_schema() -> Schema:
    # Display only, BSD/GNU intersection: number, number-nonblank,
    # squeeze-blank, show-ends/show-tabs (+v variants), unbuffered/compat
    # no-op, and the GNU show-all/show-ends/show-tabs aliases.
    shorts = {c: _flag() for c in "nbsetvuAET"}
    longs = {
        "number": _flag(), "number-nonblank": _flag(),
        "squeeze-blank": _flag(), "show-ends": _flag(),
        "show-tabs": _flag(), "show-all": _flag(),
        "show-nonprinting": _flag(),
        "help": _flag(), "version": _flag(),
    }
    return Schema(name="cat", shorts=shorts, longs=longs, allow_dash=True)


SCHEMAS: dict[str, Schema] = {s.name: s for s in (
    _ls_schema(), _wc_schema(), _date_schema(), _cat_schema())}


def get_schema(command: str) -> Schema | None:
    """The grammar for a binary basename, or None (deny) if unknown."""
    return SCHEMAS.get(command)


# ------------------------------------------------------------------ validate

@dataclass
class ShapeResult:
    """The grammar verdict plus the paths it found.

    ok=False carries a human-readable error (which names the offending
    token — the operator and the audit record both need that, not just
    "bad argv"). ok=True carries every path-typed value found, split by
    kind for scope matching. errors always fail closed; callers deny.
    """

    ok: bool
    error: str = ""
    read_paths: list[str] = field(default_factory=list)
    write_paths: list[str] = field(default_factory=list)


def _fail(token: str, why: str) -> ShapeResult:
    return ShapeResult(ok=False, error=f"operand {token!r}: {why}")


def validate(schema: Schema, args: list[str], cwd: str | None) -> ShapeResult:
    """Consume every token of argv[1:] against the grammar.

    Returns the verdict and, when valid, the path-typed values split by
    kind. Relative paths (and bare names, which are relative paths with
    no separator) require a pinned cwd — without one their resolution
    base is the gate process's own directory, which policy says nothing
    about, so the action is unreviewable and denied here, not guessed.
    """
    read_paths: list[str] = []
    write_paths: list[str] = []
    positionals = 0

    def collect(spec: ValueSpec, token: str, value: str) -> ShapeResult | None:
        if spec.kind == "read_path":
            read_paths.append(value)
        elif spec.kind == "write_path":
            write_paths.append(value)
        elif spec.kind == "enum":
            if value not in spec.values:
                return _fail(token, f"value {value!r} is not one of "
                                    f"{sorted(spec.values)}")
        elif spec.kind == "string":
            if spec.prefix is not None and not value.startswith(spec.prefix):
                return _fail(token, f"value {value!r} must start with "
                                    f"{spec.prefix!r}")
        else:  # pragma: no cover - defensive: kinds are closed above
            return _fail(token, f"internal: unhandled value kind {spec.kind!r}")
        return None

    tokens = list(args)
    i = 0
    options_open = True
    while i < len(tokens):
        token = tokens[i]
        if options_open and token == "--":
            options_open = False
            i += 1
            continue
        if options_open and token.startswith("--") and len(token) > 2:
            name, eq, inline = token[2:].partition("=")
            spec = schema.longs.get(name)
            if spec is None:
                return _fail(token, f"unknown flag for {schema.name}")
            if spec.kind == "flag":
                if eq:
                    return _fail(token, "takes no value")
            else:
                if eq:
                    value = inline
                else:
                    i += 1
                    if i >= len(tokens):
                        return _fail(token, "missing its value")
                    value = tokens[i]
                bad = collect(spec, token, value)
                if bad is not None:
                    return bad
            i += 1
            continue
        if options_open and token.startswith("-") and len(token) > 1:
            j = 1
            while j < len(token):
                spec = schema.shorts.get(token[j])
                if spec is None:
                    return _fail(token, f"unknown flag for {schema.name}")
                if spec.kind == "flag":
                    j += 1
                    continue
                # A value-taking short consumes the rest of this token
                # (`-Ipat`) or the whole next one (`-I pat`).
                rest = token[j + 1:]
                if rest:
                    value = rest
                else:
                    i += 1
                    if i >= len(tokens):
                        return _fail(token, "missing its value")
                    value = tokens[i]
                bad = collect(spec, token, value)
                if bad is not None:
                    return bad
                break
            i += 1
            continue
        # A positional (or a lone `-`, or anything after `--`). A lone `-`
        # keeps its stdin convention even after `--`: for these commands no
        # legitimate use names a file `-`, and cat reads `-` as stdin even
        # there — so `--` does not change dash handling, by design.
        if token == "-" and not schema.allow_dash:
            return _fail(token, f"lone '-' is not an operand of {schema.name}")
        if token != "-":
            bad = collect(schema.positional, token, token)
            if bad is not None:
                return bad
            positionals += 1
        i += 1

    if positionals < schema.min_positionals:
        return ShapeResult(ok=False, error=(
            f"{schema.name}: need at least {schema.min_positionals} "
            f"operand(s), got {positionals}"))
    if schema.max_positionals is not None and positionals > schema.max_positionals:
        return ShapeResult(ok=False, error=(
            f"{schema.name}: at most {schema.max_positionals} "
            f"operand(s), got {positionals}"))

    # Bare `ls` reads `.`: with no pinned cwd that location is the gate
    # process's own directory — unreviewable, therefore denied. With one,
    # the implicit read joins the scope check like any other operand.
    if (schema.reads_cwd_when_bare and positionals == 0
            and not read_paths and not write_paths):
        if cwd is None:
            return ShapeResult(ok=False, error=(
                f"{schema.name}: with no operands it reads the working "
                "directory, but no args.cwd was set — set args.cwd to a "
                "scoped path"))
        read_paths.append(cwd)

    if cwd is None and any(not p.startswith("/") for p in read_paths + write_paths):
        return ShapeResult(ok=False, error=(
            "relative path with no args.cwd set — it would resolve "
            "against the gate process's own directory, which policy says "
            "nothing about; set args.cwd to a scoped path"))
    return ShapeResult(ok=True, read_paths=read_paths, write_paths=write_paths)


def shell_operand_paths(target: str, argv: object, cwd: object) -> list[str]:
    """Every argv token naming a path, for sandbox bind derivation.

    The grammar's read+write paths when the argv is interpretable (so the
    binds are exactly the paths the PDP scope-checked — a pattern string
    that happens to look absolute is not bound, an equals-form path value
    is); the absolute-token heuristic otherwise. The fallback is reachable
    only when the PDP was bypassed — both PDP paths deny uninterpretable
    argv before any spec is built — and there it preserves the old behavior
    exactly. The cwd itself is excluded: consumers bind it directly.
    """
    args = argv if isinstance(argv, list) else []
    base = cwd if isinstance(cwd, str) else None
    schema = get_schema(Path(target).name)
    if schema is not None:
        shape = validate(schema, [a for a in args[1:] if isinstance(a, str)],
                         base)
        if shape.ok:
            return [p for p in (*shape.read_paths, *shape.write_paths)
                    if p != base]
    return [a for a in args[1:] if isinstance(a, str)]
