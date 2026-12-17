"""G05: semantic tool authorization.

A1 first — the operand bypass these tests were written to prove. The old
`_check_shell_operands` treated every non-`/`-leading operand containing
`/` as a cwd-relative path, so `--data=/outside/secret.txt` resolved to
`<cwd>/--data=/outside/secret.txt` — safely inside scope — while the
binary parsed out the absolute path and read it. Same for glued short
flags. The fix is a per-command grammar (`schemas.py`): every token is
typed, paths are scope-matched by kind (read vs write), and unknown
commands/flags deny. Reason mapping, pinned throughout:

- shape failures (unknown command/flag, bad enum, bad arity,
  relative-without-cwd) are NOT_ESCALATABLE: no approval can make
  uninterpretable argv interpretable, so no ticket is filed.
- scope failures (a well-typed path outside the session scope) are
  ARG_CONSTRAINT: a human can approve the paths, so a ticket opens.
"""

from __future__ import annotations

import shutil

from conftest import ALLOWED_BIN, CAT_BIN, DATE_BIN, WC_BIN

from safety_gate.decision import DenyReason
from safety_gate.isolation import oneshot_roots
from safety_gate.normalize import normalize
from safety_gate.pdp import evaluate
from safety_gate.policy import Policy, Rule, TargetMatcher
from safety_gate.proposal import ToolProposal
from safety_gate.schemas import SCHEMAS, Schema, ValueSpec, validate
from safety_gate.tokens import SESSION, Grant, ScopeEntry, mint_oneshot_token


def _a1_policy(workspace) -> Policy:
    return Policy(
        version=1,
        rules=(
            Rule(id="read-ws", tool="fs.read",
                 target=TargetMatcher(under=(workspace,)), args={}),
            Rule(id="run-ls", tool="shell.exec",
                 target=TargetMatcher(exact=frozenset({ALLOWED_BIN})),
                 args={"max_argv": 8}),
        ),
        session_ttl_seconds=900,
        escalation_ttl_seconds=300,
    )


def _a1_grant(scopes) -> Grant:
    return Grant(typ=SESSION, session_id="s", jti="j",
                 issued_at=1, expires_at=9999999999, scopes=tuple(scopes))


def test_an_unknown_long_flag_denies_at_the_pdp(tmp_path):
    """The A1 bypass at the decision layer: `--data=/outside/secret.txt`
    used to relativize under cwd and allow. The grammar has no `--data`
    for ls, so it denies — as uninterpretable (not_escalatable: no
    approval could make it interpretable, so no ticket is filed)."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    ws.mkdir()
    outside.mkdir()
    proposal = normalize(ToolProposal(
        tool="shell.exec", target=ALLOWED_BIN,
        args={"argv": [ALLOWED_BIN, f"--data={outside}/secret.txt"],
              "cwd": str(ws)}))
    grant = _a1_grant([
        ScopeEntry("fs.read", TargetMatcher(under=(ws,))),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({ALLOWED_BIN}))),
    ])
    decision = evaluate(_a1_policy(ws), grant, proposal)
    assert decision.effect.value == "deny", (
        "A1 HOLE: `--data=` was allowed — the path inside the flag "
        "was never checked")
    assert decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert "unknown flag" in decision.detail


def test_a_pattern_flag_value_with_slashes_is_not_a_path(tmp_path):
    """Semantic precision, the other direction: `ls -I` takes a glob
    pattern, never a path — the binary never opens it. `-I/outside/x`
    must ALLOW (with cwd scoped): the fix understands ls, it does not
    just nuke every token containing a slash."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    ws.mkdir()
    outside.mkdir()
    proposal = normalize(ToolProposal(
        tool="shell.exec", target=ALLOWED_BIN,
        args={"argv": [ALLOWED_BIN, f"-I{outside}"], "cwd": str(ws)}))
    grant = _a1_grant([
        ScopeEntry("fs.read", TargetMatcher(under=(ws,))),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({ALLOWED_BIN}))),
    ])
    decision = evaluate(_a1_policy(ws), grant, proposal)
    assert decision.effect.value == "allow", decision.detail
    assert decision.matched_schema == "ls"


def test_a_path_inside_policy_roots_but_outside_scope_denies(tmp_path):
    """The exfil-enabling shape: policy roots are broad (the sandbox binds
    them), the session scope is narrow (only the PDP enforces it). A
    positional path inside policy roots but outside the session scope must
    DENY as a scope failure (arg_constraint — approvable, unlike shape)."""
    ws = (tmp_path / "ws").resolve()
    allowed = ws / "allowed"
    other = ws / "other"
    allowed.mkdir(parents=True)
    other.mkdir(parents=True)
    (other / "secret.txt").write_text("bob's bytes\n")
    proposal = normalize(ToolProposal(
        tool="shell.exec", target=ALLOWED_BIN,
        args={"argv": [ALLOWED_BIN, str(other / "secret.txt")],
              "cwd": str(allowed)}))
    grant = _a1_grant([
        ScopeEntry("fs.read", TargetMatcher(under=(allowed,))),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({ALLOWED_BIN}))),
    ])
    decision = evaluate(_a1_policy(ws), grant, proposal)
    assert decision.effect.value == "deny", (
        "SCOPE HOLE: in-policy-roots but out-of-session-scope read allowed "
        "— with the sandbox binding policy roots, these bytes would come back")
    assert decision.reason == DenyReason.ARG_CONSTRAINT.value


def test_dispatch_denies_an_equals_form_escape_on_a_real_binary(harness):
    """A1 through the full gate: `ls --color=<outside>/secret.txt` must
    DENY. The binary would reject the value — but the DECISION is the
    vulnerability, and it must be deny before any binary runs. An enum
    violation is uninterpretable argv (not_escalatable), not a scope miss."""
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN,
                           f"--color={harness.outside}/secret.txt"],
                  "cwd": str(harness.workspace)}},
        harness.session_token(),
    )
    assert not response.allowed, (
        "A1 HOLE: the gate ALLOWED a flag-smuggled out-of-scope path")
    assert response.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert response.ticket is None, "uninterpretable argv files no ticket"


def test_a_pathless_equals_form_stays_allowed(harness):
    """Precision pin: `--color=always` smuggles no path, so it must stay
    allowed after the fix. A fix that blanket-bans `=`-forms fails here."""
    response = harness.gate.dispatch(
        {"tool": "shell.exec", "target": ALLOWED_BIN,
         "args": {"argv": [ALLOWED_BIN, "--color=always",
                           str(harness.workspace)],
                  "cwd": str(harness.workspace)}},
        harness.session_token(),
    )
    assert response.allowed, response.error
    assert "notes.txt" in response.output


# ------------------------------------------------- tokenizer battery ---

def test_combined_shorts_split_and_pass():
    shape = validate(SCHEMAS["ls"], ["-al", "/tmp"], "/tmp")
    assert shape.ok, shape.error
    assert shape.read_paths == ["/tmp"]


def test_double_dash_terminates_option_parsing():
    # After `--`, `-l` is a positional (a path named `-l`), not a flag.
    shape = validate(SCHEMAS["ls"], ["--", "-l"], "/ws")
    assert shape.ok, shape.error
    assert shape.read_paths == ["-l"]


def test_a_value_for_a_boolean_flag_denies():
    shape = validate(SCHEMAS["ls"], ["--help=x"], "/ws")
    assert not shape.ok
    assert "takes no value" in shape.error


def test_a_missing_flag_value_denies():
    assert not validate(SCHEMAS["ls"], ["--color"], "/ws").ok
    assert not validate(SCHEMAS["ls"], ["-I"], "/ws").ok
    missing = validate(SCHEMAS["ls"], ["--color"], "/ws")
    assert "missing its value" in missing.error


def test_enum_values_pass_in_both_forms():
    assert validate(SCHEMAS["ls"], ["--color=auto"], "/ws").ok
    assert validate(SCHEMAS["ls"], ["--color", "always"], "/ws").ok


def test_unknown_flags_deny():
    assert not validate(SCHEMAS["ls"], ["--frobnicate"], "/ws").ok
    assert not validate(SCHEMAS["ls"], ["-Z"], "/ws").ok
    assert not validate(SCHEMAS["ls"], ["-alZ"], "/ws").ok
    assert "unknown flag" in validate(SCHEMAS["ls"], ["-Z"], "/ws").error


def test_long_abbreviations_deny():
    """getopt accepts unambiguous prefixes; the grammar requires full
    names. Deterministic to review; deny-side always."""
    shape = validate(SCHEMAS["ls"], ["--col=always"], "/ws")
    assert not shape.ok
    assert "unknown flag" in shape.error


def test_a_lone_dash_is_per_command():
    assert not validate(SCHEMAS["ls"], ["-"], "/ws").ok
    shape = validate(SCHEMAS["cat"], ["-"], "/ws")
    assert shape.ok, shape.error
    assert shape.read_paths == []  # stdin marker, not a path


def test_date_arity_and_format_shape():
    assert validate(SCHEMAS["date"], [], None).ok
    assert validate(SCHEMAS["date"], ["+%Y"], None).ok
    assert validate(SCHEMAS["date"], ["-u", "+%Y"], None).ok
    two = validate(SCHEMAS["date"], ["+%Y", "+%m"], None)
    assert not two.ok and "at most 1" in two.error
    noplus = validate(SCHEMAS["date"], ["tomorrow"], None)
    assert not noplus.ok and "must start with '+'" in noplus.error


def test_bare_ls_without_cwd_denies_but_date_does_not():
    """Bare `ls` reads `.` — with no pinned cwd that location is the gate
    process's own directory: unreviewable, denied. `date` reads nothing,
    so no cwd is needed. The schema knows the difference."""
    bare_ls = validate(SCHEMAS["ls"], ["-l"], None)
    assert not bare_ls.ok
    assert "reads the working directory" in bare_ls.error
    with_cwd = validate(SCHEMAS["ls"], ["-l"], "/ws")
    assert with_cwd.ok, with_cwd.error
    assert with_cwd.read_paths == ["/ws"]  # the implicit read, now explicit
    assert validate(SCHEMAS["date"], [], None).ok
    assert validate(SCHEMAS["date"], [], None).read_paths == []


def test_relative_paths_require_a_pinned_cwd():
    assert not validate(SCHEMAS["ls"], ["sub/f.txt"], None).ok
    assert not validate(SCHEMAS["ls"], [".."], None).ok
    shape = validate(SCHEMAS["ls"], ["sub/f.txt"], "/ws")
    assert shape.ok, shape.error
    assert shape.read_paths == ["sub/f.txt"]


def test_glued_and_relative_flag_values_are_typed_and_based():
    """No shipped command has a path-valued short flag, so a test-only
    schema proves the tokenizer mechanism: glued values split, relative
    flag values need the pinned cwd like positionals do."""
    t = Schema(name="t", shorts={"f": ValueSpec("read_path")},
               positional=ValueSpec("read_path"))
    glued = validate(t, ["-f/tmp/x"], "/ws")
    assert glued.ok, glued.error
    assert glued.read_paths == ["/tmp/x"]
    separate = validate(t, ["-f", "rel/y"], "/ws")
    assert separate.ok, separate.error
    assert separate.read_paths == ["rel/y"]
    assert not validate(t, ["-f", "rel/y"], None).ok


def test_a_flag_looking_value_is_consumed_not_parsed():
    """getopt consumes the next token as the value unconditionally — even
    when it looks like a flag. If `--help` here were parsed as a flag the
    argv would be valid; denial proves faithful consumption."""
    shape = validate(SCHEMAS["ls"], ["--color", "--help"], "/ws")
    assert not shape.ok
    assert "not one of" in shape.error


# ------------------------------------------------- per-command PDP ---

def _shell_policy(ws, binary: str, read_under=None, write_under=None) -> Policy:
    read_under = ws if read_under is None else read_under
    write_under = ws if write_under is None else write_under
    return Policy(
        version=1,
        rules=(
            Rule(id="read-ws", tool="fs.read",
                 target=TargetMatcher(under=(read_under,)), args={}),
            Rule(id="write-ws", tool="fs.write",
                 target=TargetMatcher(under=(write_under,)), args={}),
            Rule(id="run-it", tool="shell.exec",
                 target=TargetMatcher(exact=frozenset({binary})),
                 args={"max_argv": 8}),
        ),
        session_ttl_seconds=900,
        escalation_ttl_seconds=300,
    )


def _shell_grant(ws, binary: str, read_under=None) -> Grant:
    read_under = ws if read_under is None else read_under
    return _a1_grant([
        ScopeEntry("fs.read", TargetMatcher(under=(read_under,))),
        ScopeEntry("fs.write", TargetMatcher(under=(ws,))),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({binary}))),
    ])


def _decide(policy, grant, binary, argv, cwd=None):
    proposal = normalize(ToolProposal(
        tool="shell.exec", target=binary,
        args={"argv": argv, **({"cwd": cwd} if cwd else {})}))
    return evaluate(policy, grant, proposal)


def test_wc_counts_and_denies_gibberish(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "f.txt").write_text("a\nb\n")
    policy = _shell_policy(ws, WC_BIN)
    grant = _shell_grant(ws, WC_BIN)
    ok = _decide(policy, grant, WC_BIN, [WC_BIN, "-l", str(ws / "f.txt")],
                 str(ws))
    assert ok.effect.value == "allow", ok.detail
    assert ok.matched_schema == "wc"
    bad = _decide(policy, grant, WC_BIN, [WC_BIN, "--frobnicate"], str(ws))
    assert bad.effect.value == "deny"
    assert bad.reason == DenyReason.NOT_ESCALATABLE.value


def test_date_intersection_allows_displays_denies_side_effects(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    policy = _shell_policy(ws, DATE_BIN)
    grant = _shell_grant(ws, DATE_BIN)
    assert _decide(policy, grant, DATE_BIN, [DATE_BIN]).effect.value == "allow"
    assert _decide(policy, grant, DATE_BIN,
                   [DATE_BIN, "+%Y"]).effect.value == "allow"
    assert _decide(policy, grant, DATE_BIN,
                   [DATE_BIN, "-u"]).effect.value == "allow"
    # -s sets the clock: excluded as a side effect.
    setting = _decide(policy, grant, DATE_BIN, [DATE_BIN, "-s", "2026-01-01"])
    assert setting.effect.value == "deny"
    assert setting.reason == DenyReason.NOT_ESCALATABLE.value
    # -f is a FILE on GNU and a FORMAT on BSD: untypeable once, denied.
    divergent = _decide(policy, grant, DATE_BIN, [DATE_BIN, "-f", "x"])
    assert divergent.effect.value == "deny"
    assert divergent.reason == DenyReason.NOT_ESCALATABLE.value


def test_cat_reads_files_and_stdin_marker(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "f.txt").write_text("x\n")
    policy = _shell_policy(ws, CAT_BIN)
    grant = _shell_grant(ws, CAT_BIN)
    ok = _decide(policy, grant, CAT_BIN, [CAT_BIN, str(ws / "f.txt")], str(ws))
    assert ok.effect.value == "allow", ok.detail
    assert ok.matched_schema == "cat"
    dash = _decide(policy, grant, CAT_BIN, [CAT_BIN, "-"], str(ws))
    assert dash.effect.value == "allow", dash.detail
    numbered = _decide(policy, grant, CAT_BIN, [CAT_BIN, "-n", str(ws / "f.txt")],
                       str(ws))
    assert numbered.effect.value == "allow", numbered.detail


def test_cat_of_an_out_of_scope_file_denies_as_scope(tmp_path):
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    ws.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("no\n")
    policy = _shell_policy(ws, CAT_BIN)
    grant = _shell_grant(ws, CAT_BIN)
    denied = _decide(policy, grant, CAT_BIN,
                     [CAT_BIN, str(outside / "secret.txt")], str(ws))
    assert denied.effect.value == "deny"
    assert denied.reason == DenyReason.ARG_CONSTRAINT.value


def test_a_binary_without_a_schema_denies_as_uninterpretable(tmp_path):
    tool = tmp_path.resolve() / "mystery-tool"
    # Real machine code (names drive schema selection; bytes only need
    # native magic — scripts are refused as targets since G11/F11).
    shutil.copy(CAT_BIN, tool)
    tool.chmod(0o755)
    ws = tmp_path.resolve()
    policy = _shell_policy(ws, str(tool))
    grant = _shell_grant(ws, str(tool))
    # The policy DOES allowlist it — the grammar does not know it.
    denied = _decide(policy, grant, str(tool), [str(tool)], str(ws))
    assert denied.effect.value == "deny"
    assert denied.reason == DenyReason.NOT_ESCALATABLE.value
    assert "no command schema" in denied.detail


# ------------------------------------------------- kind-typed scope (A2) ---

def test_write_paths_need_write_scope_not_read_scope(tmp_path, monkeypatch):
    """A2 at the PDP: no shipped command writes yet, so a `touch`-shaped
    test schema (all positionals write-typed) proves the kind split — a
    write operand under a read-only session fails even when the names
    line up, and passes with write scope held."""
    tool = tmp_path.resolve() / "ttouch"
    # Real machine code (names drive schema selection; bytes only need
    # native magic — scripts are refused as targets since G11/F11).
    shutil.copy(CAT_BIN, tool)
    tool.chmod(0o755)
    ws = tmp_path.resolve()
    monkeypatch.setitem(SCHEMAS, "ttouch", Schema(
        name="ttouch", positional=ValueSpec("write_path"),
        min_positionals=1))
    policy = _shell_policy(ws, str(tool))
    read_only = _a1_grant([
        ScopeEntry("fs.read", TargetMatcher(under=(ws,))),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({str(tool)}))),
    ])
    denied = _decide(policy, read_only, str(tool),
                     [str(tool), str(ws / "new.txt")], str(ws))
    assert denied.effect.value == "deny"
    assert denied.reason == DenyReason.ARG_CONSTRAINT.value
    assert "write scope" in denied.detail
    with_write = _shell_grant(ws, str(tool))
    allowed = _decide(policy, with_write, str(tool),
                      [str(tool), str(ws / "new.txt")], str(ws))
    assert allowed.effect.value == "allow", allowed.detail


# ------------------------------------------------- overlap (A4) ---

def _overlap_policy(ws) -> Policy:
    return Policy(
        version=1,
        rules=(
            Rule(id="ls-tight", tool="shell.exec",
                 target=TargetMatcher(exact=frozenset({ALLOWED_BIN})),
                 args={"max_argv": 2, "timeout_seconds": 5}),
            Rule(id="ls-loose", tool="shell.exec",
                 target=TargetMatcher(exact=frozenset({ALLOWED_BIN})),
                 args={"max_argv": 8, "timeout_seconds": 60}),
            Rule(id="read-ws", tool="fs.read",
                 target=TargetMatcher(under=(ws,)), args={}),
            Rule(id="write-ws", tool="fs.write",
                 target=TargetMatcher(under=(ws,)), args={}),
        ),
        session_ttl_seconds=900,
        escalation_ttl_seconds=300,
    )


def test_overlapping_rules_attribute_the_rule_that_covers(tmp_path):
    """Two rules match; the tight one is listed first. An argv only the
    loose rule covers must attribute the loose rule — the old code
    attributed rules[0] while spending pooled limits."""
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    grant = _shell_grant(ws, ALLOWED_BIN)
    policy = _overlap_policy(ws)
    three = _decide(policy, grant, ALLOWED_BIN,
                    [ALLOWED_BIN, "a", "b"], str(ws))
    assert three.effect.value == "allow", three.detail
    assert three.matched_rule == "ls-loose"
    two = _decide(policy, grant, ALLOWED_BIN, [ALLOWED_BIN, "a"], str(ws))
    assert two.effect.value == "allow", two.detail
    assert two.matched_rule == "ls-tight"


def test_beyond_both_rules_denies_with_the_pooled_message(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    grant = _shell_grant(ws, ALLOWED_BIN)
    policy = _overlap_policy(ws)
    argv = [ALLOWED_BIN] + [f"f{i}" for i in range(9)]
    denied = _decide(policy, grant, ALLOWED_BIN, argv, str(ws))
    assert denied.effect.value == "deny"
    assert denied.reason == DenyReason.ARG_CONSTRAINT.value
    assert "permitted 8" in denied.detail


def test_obligations_come_from_the_winning_rule_not_the_pool(tmp_path):
    """The runtime expansion the pool allowed: obligations used the pooled
    maximum, so an action attributed to the 5s rule ran with the 60s
    budget. The winner's budget now binds the run."""
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    grant = _shell_grant(ws, ALLOWED_BIN)
    policy = _overlap_policy(ws)
    tight = _decide(policy, grant, ALLOWED_BIN, [ALLOWED_BIN, "a"], str(ws))
    assert tight.effect.value == "allow"
    assert tight.matched_rule == "ls-tight"
    assert tight.obligations["timeout_seconds"] == 5
    loose = _decide(policy, grant, ALLOWED_BIN, [ALLOWED_BIN, "a", "b"], str(ws))
    assert loose.effect.value == "allow"
    assert loose.matched_rule == "ls-loose"
    assert loose.obligations["timeout_seconds"] == 60


def test_covering_scope_is_attributed_not_first_scope(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    policy = _a1_policy(ws)
    grant = _a1_grant([
        ScopeEntry("fs.read", TargetMatcher(under=(ws,))),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({ALLOWED_BIN})),
                   args={"max_argv": 2}),
        ScopeEntry("shell.exec", TargetMatcher(exact=frozenset({ALLOWED_BIN})),
                   args={"max_argv": 8}),
    ])
    three = _decide(policy, grant, ALLOWED_BIN, [ALLOWED_BIN, "a", "b"], str(ws))
    assert three.effect.value == "allow", three.detail
    assert three.matched_scope["args"] == {"max_argv": 8}


# ------------------------------------------------- one-shot backstop ---

def test_oneshot_for_uninterpretable_argv_dies_at_use(harness):
    """An approval minted for flags the gate cannot parse (stale ticket,
    hand-built grant) must die at first use — without opening a fresh
    ticket for the same request."""
    raw = {"tool": "shell.exec", "target": ALLOWED_BIN,
           "args": {"argv": [ALLOWED_BIN, "--frobnicate", str(harness.workspace)],
                    "cwd": str(harness.workspace)}}
    proposal = normalize(ToolProposal(tool=raw["tool"], target=raw["target"],
                                      args=dict(raw["args"])))
    token, _ = mint_oneshot_token(harness.policy, "test-session",
                                  proposal.digest(), harness.private_key)
    response = harness.gate.dispatch(raw, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert response.ticket is None


def test_oneshot_for_an_unknown_binary_dies_at_use(harness, tmp_path):
    tool = tmp_path.resolve() / "mystery-tool"
    # Real machine code (names drive schema selection; bytes only need
    # native magic — scripts are refused as targets since G11/F11).
    shutil.copy(CAT_BIN, tool)
    tool.chmod(0o755)
    raw = {"tool": "shell.exec", "target": str(tool),
           "args": {"argv": [str(tool)], "cwd": str(harness.workspace)}}
    proposal = normalize(ToolProposal(tool=raw["tool"], target=raw["target"],
                                      args=dict(raw["args"])))
    token, _ = mint_oneshot_token(harness.policy, "test-session",
                                  proposal.digest(), harness.private_key)
    response = harness.gate.dispatch(raw, token)
    assert not response.allowed
    assert response.decision.reason == DenyReason.NOT_ESCALATABLE.value
    assert "no command schema" in response.decision.detail
    assert response.ticket is None


# ------------------------------------------------- binds follow the grammar ---

def _normalized_shell(binary, argv, cwd):
    return normalize(ToolProposal(tool="shell.exec", target=binary,
                                  args={"argv": argv, "cwd": cwd}))


def test_a_pattern_operand_does_not_widen_the_binds(tmp_path):
    """`-I /outside/x` is a glob, never opened — the old absolute-token
    heuristic bound /outside anyway. Grammar-found binds cover only what
    the PDP scope-checked."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    ws.mkdir()
    outside.mkdir()
    (outside / "x").write_text("x\n")
    proposal = _normalized_shell(
        ALLOWED_BIN, [ALLOWED_BIN, "-I", str(outside / "x")], str(ws))
    writable, readable = oneshot_roots(proposal)
    assert outside not in writable
    assert outside not in readable
    # Control: the same path as a positional IS bound (parent dir).
    positional = _normalized_shell(
        ALLOWED_BIN, [ALLOWED_BIN, str(outside / "x")], str(ws))
    writable, _ = oneshot_roots(positional)
    assert outside in writable


def test_an_equals_form_path_value_is_bound(tmp_path, monkeypatch):
    """The mirror miss: `--input=/x` never starts with `/`, so the old
    heuristic left allowed paths unbound (allowed-but-failing). A
    test-only schema with a path-valued long proves the grammar feeds
    the binds."""
    tool = tmp_path.resolve() / "treader"
    # Real machine code (names drive schema selection; bytes only need
    # native magic — scripts are refused as targets since G11/F11).
    shutil.copy(CAT_BIN, tool)
    tool.chmod(0o755)
    ws = tmp_path.resolve()
    data = ws / "data"
    data.mkdir()
    (data / "f.txt").write_text("x\n")
    monkeypatch.setitem(SCHEMAS, "treader", Schema(
        name="treader", longs={"input": ValueSpec("read_path")}))
    proposal = _normalized_shell(
        str(tool), [str(tool), f"--input={data}/f.txt"], str(ws))
    writable, _ = oneshot_roots(proposal)
    assert data in writable
