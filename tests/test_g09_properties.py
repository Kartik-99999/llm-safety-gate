"""G09: property-based tests (hypothesis).

Invariants over generated inputs — the complement to example tests, which
pin behavior at points. Every property here is over pure or tmp-local
functions (no sandbox spawns, no model): hundreds of examples per run,
deterministic replay on failure via the printed example.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from safety_gate.audit import (
    AuditLog,
    CheckpointStore,
    attest_head,
    verify_checkpoint,
)
from safety_gate.budgets import SessionBudget
from safety_gate.decision import DenyReason
from safety_gate.keys import ensure_keypair, load_private_key, load_public_key
from safety_gate.normalize import NormalizationError, normalize
from safety_gate.policy import TargetMatcher
from safety_gate.proposal import ToolProposal
from safety_gate.redact import (
    _JWT,
    _KEY_VALUE,
    _PEM_PRIVATE,
    REDACTED,
    redact_body,
    redact_text,
)
from safety_gate.tokens import (
    GrantError,
    ScopeEntry,
    SpendLedger,
    mint_session_token,
    verify_token,
)

# Text that cannot accidentally contain a secret shape: no 'eyJ', no
# 'BEGIN', no key=value trigger words can form from this alphabet.
SAFE_TEXT = st.text(alphabet="abcdefghijkm nopqrstuvwxyz0123456789-/_.", max_size=200)
ANY_TEXT = st.text(max_size=300)
JSON_SCALAR = st.one_of(st.none(), st.booleans(), st.integers(), ANY_TEXT)
JSON_VALUE = st.recursive(
    JSON_SCALAR,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=12,
)


# ------------------------------------------------------------------ redact

@given(ANY_TEXT)
def test_redact_text_is_idempotent(s):
    assert redact_text(redact_text(s)) == redact_text(s)


@given(ANY_TEXT)
def test_redact_text_never_raises(s):
    assert isinstance(redact_text(s), str)


@given(JSON_VALUE)
def test_redact_body_never_raises_and_preserves_shape(value):
    out = redact_body(value)
    if isinstance(value, tuple):
        assert isinstance(out, list)  # tuples share the list code path
    else:
        assert type(out) is type(value)


@given(SAFE_TEXT)
def test_clean_text_passes_through_byte_identical(s):
    assert "eyJ" not in s  # guard: the generator must stay clean
    assert redact_text(s) == s


@given(ANY_TEXT)
def test_marker_appears_only_when_a_secret_shape_was_present(s):
    out = redact_text(s)
    if REDACTED in out and REDACTED not in s:
        assert (_JWT.search(s) or _PEM_PRIVATE.search(s)
                or _KEY_VALUE.search(s)), f"marker invented for {s!r}"


# ---------------------------------------------------------------- proposal

@given(JSON_VALUE)
def test_from_dict_totality(raw):
    """Anything unparseable is a ValueError — the only documented escape.
    Well-formed mappings parse to well-formed proposals."""
    try:
        proposal = ToolProposal.from_dict(raw)
    except ValueError:
        return
    assert isinstance(proposal.tool, str) and proposal.tool
    assert isinstance(proposal.target, str) and proposal.target
    assert isinstance(proposal.args, dict)


@given(st.dictionaries(st.text(max_size=8), JSON_SCALAR, max_size=3))
def test_normalize_fs_read_totality(args):
    """fs.read over arbitrary args: success with an absolute target, or
    NormalizationError. Nothing else escapes."""
    proposal = ToolProposal("fs.read", "/tmp/x", dict(args))
    try:
        result = normalize(proposal)
    except NormalizationError:
        return
    assert Path(result.target).is_absolute()


@given(st.text(max_size=100), st.sampled_from(["overwrite", "append", "bogus", ""]),
       st.integers(min_value=0, max_value=5))
def test_normalize_fs_write_totality(content, mode, extra_args):
    proposal = ToolProposal("fs.write", "/tmp/x",
                            {"content": content, "mode": mode,
                             **{f"k{i}": i for i in range(extra_args)}})
    try:
        result = normalize(proposal)
    except NormalizationError:
        return
    assert result.args["mode"] in ("overwrite", "append")
    assert result.args["content_bytes"] == len(content.encode("utf-8"))


# ----------------------------------------------------------------- matcher

SEGMENT = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-",
                  min_size=1, max_size=12)


@given(st.lists(SEGMENT, min_size=1, max_size=3),
       st.lists(SEGMENT, min_size=1, max_size=3))
def test_under_membership(root_parts, sub_parts):
    root = Path("/" + "/".join(root_parts))
    inside = str(root.joinpath(*sub_parts))
    outside = "/elsewhere/" + "/".join(sub_parts)
    matcher = TargetMatcher(under=(root,))
    assert matcher.matches(inside) is True
    assert matcher.matches(outside) is False
    assert matcher.matches(str(root)) is True  # the root itself is under it


@given(st.text(max_size=60))
def test_exact_matches_only_itself(candidate):
    matcher = TargetMatcher(exact=frozenset({"/bin/ls"}))
    assert matcher.matches(candidate) == (candidate == "/bin/ls")


@given(st.text(max_size=60))
def test_relative_targets_never_match(candidate):
    matcher = TargetMatcher(under=(Path("/srv"),))
    if candidate and not candidate.startswith("/"):
        assert matcher.matches(candidate) is False


# ------------------------------------------------------------------- audit

@given(st.lists(st.dictionaries(st.text(max_size=10), JSON_SCALAR,
                               max_size=4),
               min_size=1, max_size=15))
@settings(deadline=None)
def test_appended_log_verifies_with_sequential_chained_records(bodies):
    # Fresh dir per example: hypothesis reuses function arguments across
    # examples, so a tmp_path fixture would accumulate state between them.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        log = AuditLog(tmp_path / "audit.log")
        for body in bodies:
            log.append("note", dict(body))
        result = log.verify()
        assert result.ok, result.detail
        records = list(log.records())
        assert [r["seq"] for r in records] == list(range(1, len(bodies) + 1))
        for prev, record in zip(records, records[1:], strict=False):
            assert record["prev"] == prev["hash"]


@given(st.integers(min_value=1, max_value=20))
@settings(deadline=None)
def test_checkpoint_round_trip_over_any_log_length(n):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        key_dir = tmp_path / "keys"
        ensure_keypair(key_dir)
        log = AuditLog(tmp_path / "audit.log")
        store = CheckpointStore(tmp_path / "audit.checkpoint")
        for i in range(n):
            log.append("note", {"i": i})
        store.save(attest_head(log, load_private_key(key_dir)))
        assert verify_checkpoint(log, store.load(),
                                 load_public_key(key_dir)).ok


# ----------------------------------------------------------------- budgets

@given(st.integers(min_value=1, max_value=40))
@settings(deadline=None)
def test_action_budget_grants_exactly_the_cap(cap):
    with tempfile.TemporaryDirectory() as tmp:
        budget = SessionBudget(Path(tmp) / "budget")
        granted = sum(
            1 for _ in range(cap + 5)
            if budget.try_reserve("s", 0, cap, 10 ** 9) is None)
        assert granted == cap


@given(st.integers(min_value=1, max_value=2000),
       st.integers(min_value=1, max_value=200))
@settings(deadline=None)
def test_byte_budget_accounts_exactly(cap, chunk):
    with tempfile.TemporaryDirectory() as tmp:
        budget = SessionBudget(Path(tmp) / "budget")
        granted_bytes = 0
        while budget.try_reserve("s", chunk, 10 ** 6, cap) is None:
            granted_bytes += chunk
        assert granted_bytes <= cap
        # stopped at the boundary, not early:
        assert granted_bytes + chunk > cap


# ------------------------------------------------------------------ tokens

@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-",
              min_size=1, max_size=32),
       st.integers(min_value=30, max_value=900))
@settings(deadline=None)
def test_mint_verify_round_trip_echoes_the_grant(session_id, ttl):
    # Real wall time: PyJWT checks exp against the wall first, and the
    # injected `now` only adds strictness — a token minted at a fake past
    # is wall-expired no matter the injected clock. ttl>=30 keeps the
    # mint-to-verify gap (milliseconds) far from the boundary.
    import textwrap

    from safety_gate.policy import load_policy

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp).resolve()
        key_dir = tmp_path / "keys"
        ensure_keypair(key_dir)
        scopes = [ScopeEntry("fs.read", TargetMatcher(under=(tmp_path,)))]
        # Minting against a scope the policy covers is the caller's duty
        # (check_against_policy refuses otherwise), so cover tmp_path here.
        scoped = tmp_path / "scoped.yaml"
        scoped.write_text(textwrap.dedent(f"""\
            version: 1
            defaults: {{session_ttl_seconds: 900, escalation_ttl_seconds: 300}}
            rules: [{{id: r, tool: fs.read, target: {{under: ["{tmp_path}"]}}, args: {{max_bytes: 64}}}}]
            """).strip())
        scoped.chmod(0o644)
        import time

        policy = load_policy(scoped)
        issued = int(time.time())
        token, grant = mint_session_token(
            policy, scopes, load_private_key(key_dir),
            ttl_seconds=ttl, session_id=session_id, now=issued)
        back = verify_token(token, load_public_key(key_dir))
        assert back.session_id == session_id
        assert back.expires_at == issued + ttl
        assert back.issued_at == issued
        assert [s.tool for s in back.scopes] == ["fs.read"]


@given(st.integers(min_value=30, max_value=900),
       st.integers(min_value=0, max_value=7200))
@settings(deadline=None)
def test_expiry_is_decided_by_now_against_exp(ttl, now_offset):
    import textwrap

    from safety_gate.policy import load_policy

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp).resolve()
        key_dir = tmp_path / "keys"
        ensure_keypair(key_dir)
        scoped = tmp_path / "scoped.yaml"
        scoped.write_text(textwrap.dedent(f"""\
            version: 1
            defaults: {{session_ttl_seconds: 900, escalation_ttl_seconds: 300}}
            rules: [{{id: r, tool: fs.read, target: {{under: ["{tmp_path}"]}}, args: {{max_bytes: 64}}}}]
            """).strip())
        scoped.chmod(0o644)
        import time

        policy = load_policy(scoped)
        issued = int(time.time())
        token, _ = mint_session_token(
            policy, [ScopeEntry("fs.read", TargetMatcher(under=(tmp_path,)))],
            load_private_key(key_dir), ttl_seconds=ttl, now=issued)
        # Wall time is pinned at mint (ttl>=30, test takes milliseconds),
        # so only the injected clock decides — inclusive boundary.
        now = issued + now_offset
        try:
            verify_token(token, load_public_key(key_dir), now=now)
        except GrantError as exc:
            assert exc.reason == DenyReason.GRANT_EXPIRED
            assert now_offset >= ttl
        else:
            assert now_offset < ttl


# -------------------------------------------------------------------- spend

@given(st.lists(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-",
                        min_size=1, max_size=16),
               min_size=1, max_size=30))
@settings(deadline=None)
def test_each_jti_claims_exactly_once(jtis):
    with tempfile.TemporaryDirectory() as tmp:
        ledger = SpendLedger(Path(tmp) / "spent")
        seen: set[str] = set()
        for jti in jtis:
            assert ledger.try_spend(jti) == (jti not in seen)
            seen.add(jti)
