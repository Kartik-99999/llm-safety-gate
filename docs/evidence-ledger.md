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

## G01 — Linux CI (cleanup committed; confirming 4/4 green)

Root causes found (each reproduced in CI, fixed, re-run):

1. Bare GH runner denies mount-namespace ops to the job user: `unshare -U
   -m true` → `cannot change root filesystem propagation: Permission
   denied`; `apparmor_restrict_unprivileged_userns=1`. (Run 48958519893,
   job 150582052926.) The gate correctly failed closed (231 skips via
   `conftest.py:96`, 1 CLI deny). Fix: Linux jobs run in `--privileged`
   containers (`python:3.1X-bookworm`) as non-root `tester`, where
   `unshare`/`bwrap` succeed and `verify()` reports OK. Non-root is
   load-bearing: `test_an_unwritable_log_file_stops_the_gate` skips as
   root, so root execution would bypass a security test.
2. REAL PRODUCT BUG — missing loader binds: first Linux execution failed
   `verify()` with `bwrap: execvp .../.venv/bin/python: No such file or
   directory` (run 48958837008). The binary was bound; its PT_INTERP
   (`/lib64/ld-linux`) was not. Fix: `/lib`, `/lib64`, `/usr/lib64` in
   `default_runtime_paths()` (`sandbox.py`).
3. REAL PRODUCT BUG — package never bound: the child runs `-m
   safety_gate.sandbox_runner`, but no spec bound the package dir, so every
   Linux action would have died at import. Fix: `package_path_entry()`
   ro-binds the sys.path entry (code-only; site-packages normally,
   `<repo>/src` for editable installs). `verify()` now also asserts
   `runner_import == ok`, proving the real entry point, not just a
   stdlib-only probe.
4. REAL PRODUCT BUG — `--ro-bind` of `/dev/null`, `/dev/urandom`:
   bwrap mounts ro-binds `nodev`, so the child's stdin redirect failed
   with EACCES (`cannot execute ...: [Errno 13] Permission denied:
   '/dev/null'`, run 48963900364). Fix: dropped; `--dev /dev` already
   provides working nodes. (macOS never reads this list.)
5. REAL PRODUCT BUG — allowlisted shell binaries unbound: `/usr/bin/ls`
   did not exist in the namespace. Fix: `for_policy` + harness bind
   `_roots(policy, "shell.exec")` ro (least privilege: exactly the
   authorized binaries); one-shot extras bind the approved binary ro
   (`pep.py:_oneshot_sandbox`).
6. TEST PORTABILITY — `/bin/ls` etc. hardcoded: merged-/usr resolves to
   `/usr/bin/*`, disagreeing with exact-match policy. Fix: resolve
   `ALLOWED_BIN`/`DENIED_BIN`/`SHELL_BIN` at import (`conftest.py:25-31`).
   Product resolve-then-match behavior unchanged.
7. TEST PORTABILITY — sysctl `kern.proc` probes are macOS-only (no such
   symbol in glibc → AttributeError). Fix: platform-split with explicit
   skipifs; Linux asserts host-PID invisibility + small count via /proc,
   with a host-side control.

- Run 48965427689: test-linux 3.11/3.12 SUCCESS, test-macos 3.11/3.12
  SUCCESS (4/4 required jobs green). Linux tally: `331 passed, 24
  skipped` — identical to macOS local (`pytest -q` exit 0, 331/24).
  Skips: 22 model-gated + 2 platform-conditional, all reasoned (`-rs`).
- Bare-runner viability RESOLVED (run 48965890262, TEMPORARY
  `probe-bare-runner` job, all exits quoted from CI log): `unshare
  exit=1` (`cannot change root filesystem propagation: Permission
  denied`) — bare runner unchanged — but `bwrap exit=0`, `backend:
  bubblewrap`, `verify: OK`. Setuid bwrap never needed the denied op,
  so the original red was the four product bugs + two portability
  issues above, never environmental incapacity. Diagnosis refined:
  root cause #1 stands as the *observed* restriction, but it did not
  cause the red run. Containers kept for hermeticity (pinned image
  immune to the 24.04→26.04 runner drift seen mid-mission), not
  necessity. Probes confirmed absent: `packaging.tags`,
  `importlib.metadata` gone; `sysconfig`+`tomllib` stdlib-read-only.
  Probe job removed post-reading; header comment rewritten to state
  the proven history instead of the original (wrong) conclusion.
- G08 follow-up recorded: `verify()` net/enumerate probes are vacuous on
  Linux (exception → "blocked"); must be strengthened, not relied upon.
