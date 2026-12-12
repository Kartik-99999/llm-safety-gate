# Mission 1 — Evidence Ledger

Branch: `engineering/security-assurance-v2` (from `origin/main@78c1027`).
Rule: every claim below names a command, exit code, count, or SHA. No entry
without evidence.

## G00 — Baseline (PARTIAL)

- `git fetch origin` → exit 0. `origin/main=78c1027a694e848ad5e29294bca8e61a3f5b29fe`
  ("Security hardening pass ... (#4)"), matches mission baseline prefix.
- Local `main=c6f8d6bbd337a15da7e4b4a41dce3a14e467ab08` (behind by 1);
  `hardening/security-pass=d5a280a0697547297694a6cc231535bd6c124b82`.
- `git diff origin/main d5a280a --stat` → empty; both trees
  `9bd9acd1ee6f76fd2f75f57d1b7e27ede2bf3458`. 78c1027 is the PR-#4
  squash-merge twin of d5a280a. Hardening vs c6f8d6b: 33 files, +2354/-146.
- [PR #4](https://github.com/Kartik-99999/llm-safety-gate/pull/4): MERGED
  2026-12-07T03:33:33Z, merge commit 78c1027. (`gh pr view 4`)
- CI runs 47742531449 (push@d5a280a), 47743170882 (PR@d5a280a), 47743207095
  (push main@78c1027): all `failure`. macOS 3.11/3.12 green; Ubuntu
  3.11/3.12 red (incl. jobs 146378980710/711).
- Ubuntu failure, identical 6/6 jobs: `FAILED
  tests/test_cli.py::test_propose_allows_an_in_scope_action`, `assert (1 ==
  0)` at `tests/test_cli.py:112`; tally `1 failed, 121 passed, 231 skipped`.
- Local baseline (fresh /tmp clones, python3.12.16 venv,
  `pip install -e '.[dev]'` exit 0): `pytest tests -q -rs` → exit 0,
  **331 passed, 0 failed, 22 skipped** on both origin/main and d5a280a,
  skip lists byte-identical. Skips = 13 Ollama + 9 classifier weights.
- Skip-inflation mechanism (inspected, not yet executed on Linux):
  `tests/conftest.py:83-97` session fixture skips all dependents when
  `detect_backend()`/`verify()` raises `SandboxUnavailable`; the CLI path
  (`src/safety_gate/pep.py:214-230`) instead builds `executor=None` and
  denies with `sandbox_unavailable` (`pep.py:376`), which is the single
  Ubuntu failure (rc=1). UNVERIFIED: exact DENY string on Ubuntu (G01).
- Spec/gap review: base vs hardening guarantee lists + residuals R1–R8
  recorded in workflow result g00d (55 tool calls; full data in run index).
  Note: run summary flagged g00d "missing", but the delivered result
  envelope carries `complete:true` with full evidence — discrepancy noted,
  evidence accepted as inspected.
- Residual risk register (short): R1 no uid separation / co-located
  checkpoint+state; R2 checkpoint rollback + truncate-to-checkpoint;
  R3 macOS reads unconfined + open mach-lookup; R4 parent-dir TOCTOU,
  no shell nlink check; R5 bare-name operands, multi-call binaries,
  exec-gadget flags; R6 vacuous net/enumerate probes, verify-once;
  R7 no rlimits, unbounded communicate(), FIFO block, uncapped timeout;
  R8 unpinned deps, no lockfile/SBOM, no fuzz harness.

G00 verdict: **PARTIAL** (Linux execution + exact Ubuntu DENY string open → G01).

## G01 — Linux CI (in progress)

- (pending) diagnostic CI probe results.
