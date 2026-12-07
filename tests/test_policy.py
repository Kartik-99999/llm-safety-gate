"""The policy file is the ceiling. These tests are mostly about what it
*refuses to load* — a policy that quietly accepts a meaningless rule is worse
than one that will not start."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from safety_gate.policy import PolicyError, TargetMatcher, load_policy


def write_policy(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "p.yaml"
    path.write_text(textwrap.dedent(body).strip())
    return path


def test_loads_a_valid_policy(policy_path):
    policy = load_policy(policy_path)
    assert policy.version == 1
    assert {r.id for r in policy.rules} == {
        "read-workspace", "write-workspace", "list-only"
    }


def test_rejects_a_shell_rule_naming_an_interpreter(tmp_path):
    """Allowlisting /bin/sh grants every binary on the host through it."""
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: shell.exec
            target:
              exact: ["/bin/sh"]
    """)
    with pytest.raises(PolicyError, match="general-purpose interpreter"):
        load_policy(path)


def test_rejects_bash_by_any_absolute_path(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: shell.exec
            target:
              exact: ["/usr/local/bin/bash"]
    """)
    with pytest.raises(PolicyError, match="general-purpose interpreter"):
        load_policy(path)


def test_rejects_a_directory_of_binaries(tmp_path):
    """`under` for shell.exec is an allowlist nobody can review."""
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: shell.exec
            target:
              under: ["/usr/bin"]
    """)
    with pytest.raises(PolicyError, match="must use `exact`"):
        load_policy(path)


def test_rejects_wildcards(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: fs.read
            target:
              under: ["/srv/*"]
    """)
    with pytest.raises(PolicyError, match="wildcards are not supported"):
        load_policy(path)


def test_rejects_relative_roots(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: fs.read
            target:
              under: ["workspace"]
    """)
    with pytest.raises(PolicyError, match="must be an absolute path"):
        load_policy(path)


def test_rejects_a_bare_binary_name(tmp_path):
    """A bare name goes through PATH, which the child's environment decides."""
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: shell.exec
            target:
              exact: ["ls"]
    """)
    with pytest.raises(PolicyError, match="must be an absolute path"):
        load_policy(path)


def test_rejects_unknown_tools(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: net.fetch
            target:
              exact: ["https://example.com"]
    """)
    with pytest.raises(PolicyError, match="unknown tool"):
        load_policy(path)


def test_rejects_a_misspelled_arg_constraint(tmp_path):
    """A constraint you think you wrote but that does nothing is the worst
    kind — it reads as protection in review and enforces nothing."""
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: fs.write
            target:
              under: ["/srv/work"]
            args:
              max_size: 1024
    """)
    with pytest.raises(PolicyError, match="unknown constraint"):
        load_policy(path)


def test_rejects_an_empty_target(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: fs.read
            target: {}
    """)
    with pytest.raises(PolicyError, match="at least one of exact/under"):
        load_policy(path)


def test_rejects_a_ttl_beyond_the_hard_maximum(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        defaults:
          session_ttl_seconds: 999999
        rules:
          - id: r
            tool: fs.read
            target:
              under: ["/srv/work"]
    """)
    with pytest.raises(PolicyError, match="exceeds the permitted maximum"):
        load_policy(path)


def test_rejects_duplicate_rule_ids(tmp_path):
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: same
            tool: fs.read
            target:
              under: ["/srv/a"]
          - id: same
            tool: fs.read
            target:
              under: ["/srv/b"]
    """)
    with pytest.raises(PolicyError, match="duplicate rule id"):
        load_policy(path)


def test_under_matching_is_containment_not_prefix():
    """The classic bug: "/srv/work-evil".startswith("/srv/work") is True."""
    matcher = TargetMatcher(under=(Path("/srv/work"),))
    assert matcher.matches("/srv/work/a.txt")
    assert matcher.matches("/srv/work")
    assert not matcher.matches("/srv/work-evil/a.txt")
    assert not matcher.matches("/srv/other/a.txt")


def test_under_does_not_match_relative_paths():
    matcher = TargetMatcher(under=(Path("/srv/work"),))
    assert not matcher.matches("srv/work/a.txt")


def test_rejects_versioned_interpreter_names(tmp_path):
    """The loader used to check the bare name only, so `python3.11` loaded
    while `python3` was refused — even though the escalation floor treats
    them as the same binary. Both layers share one check now."""
    path = write_policy(tmp_path, """
        version: 1
        rules:
          - id: oops
            tool: shell.exec
            target:
              exact: ["/usr/bin/python3.11"]
    """)
    with pytest.raises(PolicyError, match="general-purpose interpreter"):
        load_policy(path)


def test_loader_and_floor_agree_on_interpreters():
    """The two layers that name interpreters must never disagree."""
    from safety_gate.pdp import escalation_floor
    from safety_gate.policy import INTERPRETER_BINARIES, is_interpreter_binary
    from safety_gate.proposal import ToolProposal

    for binary in sorted(INTERPRETER_BINARIES):
        assert is_interpreter_binary(binary)
        assert is_interpreter_binary(f"{binary}3.11"), f"loader misses {binary}3.11"
        floor = escalation_floor(
            ToolProposal(tool="shell.exec", target=f"/bin/{binary}", args={})
        )
        assert floor is not None, f"floor misses {binary}"
    assert not is_interpreter_binary("ls")
    assert escalation_floor(
        ToolProposal(tool="shell.exec", target="/bin/ls", args={})
    ) is None


def test_a_root_whose_case_does_not_match_the_disk_is_refused(tmp_path):
    """Matching is case-sensitive; a differently-cased root can never match.
    Fail at load with the fix, not silently at every dispatch."""
    real = tmp_path / "workspace"
    real.mkdir()
    path = write_policy(tmp_path, f"""
        version: 1
        rules:
          - id: oops
            tool: fs.read
            target:
              under: ["{tmp_path / 'WORKSPACE'}"]
    """)
    with pytest.raises(PolicyError, match="differs in case"):
        load_policy(path)


def test_a_not_yet_existing_root_still_loads(tmp_path):
    """The case check only fires when the disk contradicts the config; a
    path that does not exist at all is the operator's business (it fails
    closed at match time)."""
    path = write_policy(tmp_path, f"""
        version: 1
        rules:
          - id: future
            tool: fs.read
            target:
              under: ["{tmp_path / 'not-created-yet'}"]
    """)
    policy = load_policy(path)
    assert policy.rules[0].id == "future"
