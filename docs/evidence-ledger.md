# Mission 1 — Evidence Ledger

Branch: `engineering/security-assurance-v2` (from `origin/main@78c1027`).
Rule: every claim below names a command, exit code, count, or SHA. No entry
without evidence.

## G00 — Baseline (VERIFIED; closed during G01)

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
  Ubuntu failure (rc=1). Exact DENY string RESOLVED (see below).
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

- Exact baseline-Ubuntu DENY string (job 146376818776, `propose` rc=1),
  assembled with per-slot provenance — quoted (Q) vs reconstructed (R):
  `DENY    sandbox_unavailable  audit_seq=2` (Q: format `cli.py:255`,
  byte-identical since baseline; seq proven 2 by live probe of the
  identical deny path, `/tmp/g01_deny_probe.py`, init_rc=0 token_rc=0
  propose_rc=1); second line `        no verified OS sandbox is
  available, so this action cannot be confined and will not be run:
  bubblewrap: self-test produced no result (exit=1, stderr=bwrap:
  execvp /opt/hostedtoolcache/Python/3.11.18/x64/bin/python: No such
  file or directory` (Q: prefix `pep.py:378-382` + `_run_probe`
  construction, both unchanged since baseline; `bubblewrap:
  ...exit=1, stderr=bwrap: execvp ...: No such file or directory`
  quoted verbatim from Linux CI run 48959129889 job 150583980826,
  same code path and failure mode; R: the sys.executable path only,
  from the baseline log's `Successfully set up CPython (3.11.18)` +
  `pythonLocation: /opt/hostedtoolcache/Python/3.11.18/x64` with
  `python -m pytest` invocation); then a lone `)` line (Q: bwrap
  stderr's trailing `\n` lands before `_run_probe`'s closing paren —
  confirmed by the `)` continuation line after each SKIPPED reason in
  run 48959129889). Mechanism proven: bwrap 0.11.1 WAS installed at
  baseline (`bubblewrap is already the newest version`, same job
  log), so `detect_backend()` succeeded and `verify()` failed on the
  missing-loader-bind bug (G01 cause #2) — PT_INTERP unbound →
  execvp ENOENT → `produced no result` → deny + 231 conftest skips
  carrying this same message (unprinted: baseline ran `pytest -q`
  without `-rs`).
- CORRECTION: G01 cause #2 was first cited as run 48958837008; that
  run's Linux jobs died pre-install (ModuleNotFoundError) and never
  ran `verify()`. True citation is run 48959129889 (job
  150583980826). Ledger fixed; no conclusion changes.

G00 verdict: **VERIFIED** (Linux execution via G01's 331/24; DENY string
above with one labeled reconstructed slot: the sys.executable path).

## G01 — Linux CI: VERIFIED

- Confirmation run 48966481600 (post-cleanup, commit 86a5d4c): 4/4
  SUCCESS, no TEMPORARY jobs remain. Linux tallies quoted from CI
  logs: 3.12 → `331 passed, 24 skipped in 61.11s`; 3.11 → `331
  passed, 24 skipped in 50.68s`. Local macOS: 331/24 (`pytest -q`
  exit 0). G01 complete: no test bypassed, no assertion weakened —
  four product bugs and two portability issues fixed at root cause.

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
   directory` (run 48959129889, job 150583980826; first mis-cited as
   48958837008, whose jobs died pre-install — see CORRECTION above).
   The binary was bound; its PT_INTERP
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

## G02 — Control-plane isolation: VERIFIED

New module `src/safety_gate/isolation.py` (~340 lines): `TrustedPaths`
(keys/state/policy, resolved once), `IsolationError`, `check_roots`
(bidirectional overlap; keys/state excluded from every root kind,
policy file excluded from writable roots — parent-dir rename covered by
the same condition, no second branch), `check_policy_roots`,
`check_workspace_layout`, `oneshot_roots` (single derivation shared by
approve/dispatch/execution), `check_oneshot_proposal`,
`ensure_private_dir` (best-effort 0700 repair), `verify_private_key`
(refuse group/other-readable; rotate guidance, never silent chmod).

Enforcement points, each fail-closed:
- `Sandbox.for_policy` (now requires `trusted:`): checks the WHOLE spec
  incl. runtime entries *before* backend detection (deterministic without
  a backend — pinned by
  `test_for_policy_refuses_before_backend_detection`, which breaks
  `detect_backend` and still expects `IsolationError`); populates
  `spec.denied` from `trusted.sealed`. Closes the G01 flat-layout note
  (home under sys.prefix/editable src would ro-bind its own keys).
- `Sandbox.with_extra_roots`: re-checks extras (last resort), preserves
  `denied` (a widening must never narrow denies).
- Dispatch step 6b (new, pre-spend): one-shot grants touching trusted
  state refused as NOT_ESCALATABLE (no fresh ticket, grant unspent —
  proven by double-dispatch test asserting the second refusal is still
  NOT_ESCALATABLE, not GRANT_SPENT).
- `escalations approve`: refuses pre-prompt (rc 2, `cannot approve`).
- `gate init`: workspace-layout check before any mkdir (rc 1, nothing
  written) + policy-roots check after load (fail fast; from_paths
  re-checks at every start since the file can change — init-only would
  be TOCTOU).
- `load_private_key`: mode `& 0o077` refuses at every load (creation
  modes without load checks are a comment, not a control).
- `load_policy`: group/other-writable refuses (PolicyError, exit 2).
  Ownership deliberately NOT checked: root-owned read-only policy is a
  legitimate hardened setup. Same reasoning: no euid-owner checks on
  keys (mode check + OSError wrap subsume the attacks).
- `from_paths`: repairs state dir to 0700 every start (filenames leak
  ticket/grant ids); `IsolationError` propagates (an unsafe deployment
  must not start even in deny-all mode — that would misattribute a
  deployment bug to the sandbox). `main()` renders it exit 2.

macOS trusted-state read isolation (proves the "cannot access" half
where reads are otherwise unconfined): `SandboxSpec.denied` becomes
`(deny file-read* (subpath ...))` rules under the broad allow.
Viability proven empirically BEFORE coding: direct `sandbox-exec`
probes — unresolved deny path matches nothing (exit 0, leaked:
symlinked /tmp), resolved path denies (EPERM, exit 1) while sibling
reads pass. `verify()` gains a `denied_read` probe asserting `blocked`
on BOTH backends (absence on bwrap, deny rule on mac). General macOS
read confinement stays honestly `confines_reads = False` → G03.

Honesty boundary (module docstring states it): same-uid DAC + sandbox
is what is achieved; genuine privilege isolation (uid-separated signing
broker) is a documented non-goal for the CLI architecture, NOT claimed.
Policy reads permitted both platforms (ceiling is not secret; integrity
only) — uniform deny was considered and rejected (would break
policy-in-workspace deployments for no gain, and diverge by platform).

Tests: `tests/test_isolation.py`, 37 tests — 30 pure/deterministic (no
backend needed: 10-case overlap matrix incl. prefix-sibling,
guard-before-detect with broken `detect_backend`, runtime-entries via
monkeypatched binds, 4 one-shot derivations, 5 init layouts incl.
nothing-written, 7 perm/state checks incl. from_paths repair,
AST import-closure for child side with canaries + direct-name check
for agent.py), 7 sandboxed (denied plumbing, 2 extra-roots incl.
deny-preservation, forced-allow key-read fails with no key bytes,
forced audit-log write fails with chain still verifying, one-shot
dispatch refused unspent, CLI approve refused). 6 pre-existing tests
needed layout fixes (fixture `outside`
tmp root → subdir; shell operand dir → file): each bound trusted state
through parent-dir derivation — the exact vulnerability shape the guard
removes. Zero assertion changes; all 6 still assert their original
claims.

- Local: `pytest -q` exit 0, `368 passed, 24 skipped` (was 331/24).
- Run 48968789301 (commit 032ec87): 4/4 SUCCESS, every job `368
  passed, 24 skipped` (Linux 3.11/3.12 prove the bwrap-absence half of
  the forced-allow negatives; macOS 3.11/3.12 prove the SBPL-deny
  half). Skip count unchanged (22 model-gated + 2 platform).
  G02 complete: 6 fixture-layout fixes, zero assertion changes, no new
  skips, no bypasses.

## G03 — Capability-bound sandboxing: VERIFIED

Two halves: per-action specs (both platforms) and genuine macOS read
confinement. The macOS half was an investigation first — every element
below was probed directly with `sandbox-exec` before being encoded.

macOS read-confinement discovery (all on this machine, `sandbox-exec` +
`log show` subsystem `com.apple.sandbox.reporting`):
- The old "not expressible" conclusion was wrong, precisely located:
  startup does `file-read-data /` + `file-read-metadata /` on the root
  ITSELF (violation log quoted), which no enumeration of children can
  cover. `(literal "/")` covers exactly that — and empirically nothing
  else (`ls /` still EPERM under it).
- Narrowed reads compose: literal-"/" anchor + metadata-only ancestor
  literals (traverse works, `ls` of the ancestor EPERM — proven) +
  subpath allows for trees + literal allows for files. Sibling reads
  outside the allowlist EPERM; nested allowed reads work.
- Python needs `-P`: with cwd outside the allows, every `import` dies
  with EPERM inside importlib (`_path_importer_cache`; ENOENT would be
  caught, EPERM is not — the same code works on Linux where the unbound
  cwd fails with ENOENT). `-P` fixes it from any cwd (probed).
- sys.path[0] shadowing is a REAL pre-existing vuln, both platforms: a
  `safety_gate.py` in the runner's cwd EXECUTED (`SHADOW-RAN-INSTEAD`
  printed) without `-P`; ignored with `-P`. The runner's cwd is
  routinely agent-writable. Fixed by `CHILD_PYTHON_FLAGS = ("-P",)` on
  both argv sites (runner + verify probe); regression test proven
  load-bearing (passes with, fails without, verified by temporary
  revert). Cross-ref G04 (substitution sensitivity generally).
- Framework re-exec is gated: homebrew/setup-python re-exec into
  `.../Python.app/Contents/MacOS/Python`, surfacing as `posix_spawn ...
  Undefined error: 0`. Covered by `process-exec (subpath
  sys.base_prefix)` — probed that subpath-qualified exec composes
  (allowlisted exec runs, other exec refused exit 71).
- First exec is gated too (probed): the interpreter's whole resolution
  chain needs read+exec literals — hence `_mac_link_forms`.
- argv[0] is parent-resolved only (`_child_python`): full resolution
  would lose the venv (pyvenv.cfg sits next to argv[0]'s directory);
  unresolved parents would fail the exec gate (`/tmp/...` spawn
  refused — probed).
- Ancestor-listing leak: NONE (metadata-only ancestors cannot be
  listed — probed both directions). The one accepted breadth: an
  allowlisted tree's own entries are listable (necessary), and the
  runtime trees vary honestly by Python layout (homebrew narrow;
  system `/usr`-prefixed would be broader — documented, still excludes
  $HOME//etc).
- Non-goals confirmed by probe: file-read allows do NOT gate exec
  (non-allowlisted cat spawned+read — hence per-binary exec literals);
  default-deny gates exec with no explicit deny needed.

Implementation (`sandbox.py` + `isolation.py` + `pep.py`):
- `SandboxExecBackend.confines_reads = True`; profile rebuilt:
  narrowed reads (anchor/ancestors/trees/files), per-binary exec
  literals (readable files), base_prefix exec subpath, writable roots
  get read+write (read-after-write parity with bwrap --bind), /dev
  null reads added (subprocess stdin), G02 trusted denies KEPT as
  backstop after the allows. `verify()` now asserts `read_outside`
  blocked on macOS (the flip) alongside `denied_read`.
- `default_runtime_paths()` platform-split: macOS drops
  `/System/Library`, `/Library/Developer`, whole `/opt/homebrew`
  (imports incl. ssl proven without them), keeps `/opt/homebrew/lib`
  + `/opt/homebrew/opt` (dylib homes; `.../etc` secrets excluded).
  Linux list byte-identical to before (zero regression surface there).
- `Sandbox.for_action(proposal, clamp_to=)` (replaces
  `with_extra_roots`, deleted): minimal per-action spec from
  `oneshot_roots`, clamped into the session's granted ceilings
  (`clamp_roots`: inside→keep, covering→narrow to ceiling,
  disjoint→drop/fail-closed), minimal runtime (bins travel via
  readable, where macOS makes exec literals and bwrap ro-binds),
  denies from trusted, overlap-guarded. `clamp_to=None` only for
  approved one-shots and PDP-bypassing tests, written out (no
  default — a forgotten clamp must never silently widen).
- `_permit` builds the action sandbox for EVERY execution (session
  clamped to grant scopes — shell also against file scopes, mirroring
  the PDP's operand layers; one-shot explicit-None); `_oneshot_sandbox`
  deleted. Nothing executes under the standing spec anymore.
- `verify()` resolves its tmp paths (the child must open
  `/private/var/...`, never traverse the deliberately unallowlisted
  `/var` link). Shell operands name RAW paths (normalize rewrites only
  target/cwd), so `for_action` collects their symlink files into
  `spec.links` (macOS: readlink literals) AND binds each link's parent
  into readable (bwrap: an unmounted link does not resolve — Linux CI
  run 48972724175 failed `test_shell_operand_through_a_symlinked_dir`
  on exactly this while macOS passed, a genuine cross-platform model
  gap, fixed at root cause). A link literal reveals one target string;
  the target still needs its own allow; link parents join BEFORE the
  clamp so out-of-grant links fail closed. G05 owns operand semantics;
  this preserves the status quo, nothing more.

Tests: `tests/test_confinement.py` (11: shadow hijack, 4 split-grant
discriminators incl. positive control + clamp edge, 5 pure profile-shape
units incl. link-chain loop cap, 1 symlinked-operand traversal);
`test_isolation.py` +3 clamp units, 2
`with_extra_roots` tests rewritten onto `for_action` (same guarantees:
refusal + deny preservation + minimality — mechanism replaced, pins
re-anchored, not weakened);
`test_read_confinement_matches_what_the_backend_claims` strengthened to
unconditional (the allowed-leak branch it was written to shed is shed);
`_exec_python` builds explicit unclamped action sandboxes + `-P`
grandchild (with honesty note); curl-test docstring notes the macOS
spawn-layer pass.

- Local: `pytest -q` exit 0, `382 passed, 24 skipped` (was 368/24:
  +1 shadow, +3 clamp, +4 split-grant/edge, +5 profile units, +1
  operand-link).
- Run 48973149602 (commit e122ab3): 4/4 SUCCESS, every job `382
  passed, 24 skipped`. The intermediate run 48972724175 (commit
  685daca) went 2/2 macOS green + 2/2 Linux red on exactly one test
  (`test_shell_operand_through_a_symlinked_dir_works`) — the bwrap
  link-parent gap above — and the fix commit turned all four green
  with no other changes. Skip count unchanged (22 model-gated + 2
  platform). G03 complete: one test strengthened (read-confinement
  unconditional), two re-anchored onto `for_action` (same guarantees
  + minimality), zero assertions weakened, no bypasses. Residual R3
  (macOS reads unconfined) CLOSED: `confines_reads = True` both
  backends, proven by `verify()` + unconditional independence test on
  both platforms.

## G04 — Filesystem security: VERIFIED

Three mechanisms, each probed before being encoded:

1. fs open-time verification (`tools/fs.py::_verify_opened`, replaces
   `_single_link`): one coherent `fstat` sample proving S_ISREG (no
   fifo/dir/device) + nlink == 1, then an fd-path reverse lookup
   (`/proc/self/fd` on Linux, `F_GETPATH` on macOS — call shape probed
   directly: `fcntl.fcntl(fd, F_GETPATH, b"\x00"*1024)`, exists on
   macOS CPython, no hardcode needed) proving the opened file still
   lives at the authorized name. That closes the parent→symlink
   window `O_NOFOLLOW` cannot see — the exact hole the old module
   docstring declared out of scope. `O_NONBLOCK` on both opens so a
   swapped-in fifo cannot hang the open; the S_ISREG leg then refuses
   it. Case-folded comparison only as a darwin-only documented
   fallback (case-insensitive APFS); anything unverifiable refuses.
   Design note recorded: openat-component-wise traversal was
   considered and rejected — identical escape-boundary coverage to
   open+fdpath (a real-dir→real-dir swap is undetectable either way),
   so the simpler primitive wins. Content-at-same-name swaps
   (rename-onto, dir-swap-same-name) remain a STATED residual: µs
   window, no escape from authorized names possible, same-UID active
   racer required — the read-content-TOCTOU no tool defends without
   freezing the fs.
2. Executable substitution (`proposal.exec_digest` + normalize
   `_hash_binary` + `tools/shell._verified_binary`): normalize pins
   sha256 of the resolved binary bytes (opened O_NOFOLLOW |
   O_NONBLOCK, S_ISREG-checked, bounded by BINARY_PIN_MAX_BYTES=64MiB
   — hashing is model-triggered authorize-time work); the digest is
   part of `digest()`, so one-shot grants bind approved BYTES and the
   approve prompt prints `binary sha256:` for shell tickets. Exec
   re-opens, re-hashes, and refuses on mismatch with a re-propose
   message. On Linux the child executes `/proc/self/fd/N` (the hashed
   fd itself, argv[0] kept as the real path for multi-call binaries) —
   no name left to race; macOS re-executes the verified path and the
   summary says `exec_method: verified-path`, stating the µs residual
   (no fd-exec without giving up per-binary exec gating). Trust
   split: `from_dict` DROPS any supplied digest (model must not bless
   its own bytes); new `from_parent_dict` carries the gate-generated
   digest over the parent→child pipe (runner line 29); `exec_`
   refuses `exec_digest=None`, so only normalized proposals execute.
3. Truncate-after-verify (found BY the new tests, not by review):
   `fs.write` opened overwrite mode with O_TRUNC, so a swapped-in
   victim file was WIPED before verification refused — the refusal
   was honest about "pwned" never landing but silent about the
   destruction. Open is now truncate-free; `ftruncate(fd, 0)` runs
   only after `_verify_opened` passes.

Tests: `tests/test_g04_fs_races.py` (13: parent→symlink redirect of
read + write incl. victim-content preservation, fifo read + write via
thread-completion non-hang proof, directory-as-file, hardlink-plant
on write incl. secret preservation, digest pin value, pinning-limit
refusal via 64MiB+1 sparse file, model-digest dropped, parent-pipe
round-trip + type rejection, no-digest exec refusal with marker
proof, substitution refusal with neither-bytes-ran proof,
exec-report audit fields incl. platform exec_method);
`test_cli.py` +1 (approve prompt shows the pinned sha256 for a shell
ticket). All plant-then-use, zero timing dependence.

- Local (new project venv `.venv`, py3.12, editable install —
  previously local runs used a foreign venv without the package
  installed, which starved the sandbox child of imports and skipped
  245 tests; the venv restores the CI profile locally): `pytest -q`
  exit 0, `396 passed, 24 skipped` (was 382/24: +13 G04, +1 CLI).
  Intermediate failure note: first venv run went 12 red on
  `os.lseek(fd, 0, SEEK_SET)` arity — my bug, fixed, then full green.
  Baseline re-verified identical-profile on clean worktree before
  claiming zero regressions.
- Run 48974993756 (commit 91a3f35): 4/4 SUCCESS, every job `396
  passed, 24 skipped` — first green exercise of the Linux-only legs
  (`verified-fd` exec via `/proc/self/fd/N`, `/proc/self/fd`
  reverse lookup) and the macOS legs (`F_GETPATH`, `verified-path`)
  on both Python versions. Skip count unchanged (22 model-gated + 2
  platform): zero new skips, zero assertions weakened. G04 complete:
  parent→symlink escape closed, special-file swaps refused without
  hangs, hardlink plants refused on both read and write paths,
  executable substitution bound to bytes (fd-pinned on Linux,
  re-verified with a stated µs residual on macOS), and the
  truncate-before-verify destruction the new tests caught is fixed
  at root cause.

## G05 — Semantic tool authorization: IN PROGRESS (audit)

Audit of `_check_shell_operands` (`pdp.py:234-299`) + `_effective_limits`
(`pdp.py:185-203`), read 2026-12-12, all confirmed in code (no probes yet):

- A1 (bypass, to prove): `--opt=/outside/path` and glued `-I/outside`
  forms. The check treats any non-`/`-leading operand containing `/` as
  a cwd-relative path, so `(base / "--flag=/etc/passwd")` resolves
  under the scoped cwd and PASSES — while the binary parses out the
  absolute path. Any allowlisted binary with `--opt=path` flags is
  affected. Needs a failing-then-passing regression test with a real
  binary before the schema work claims it.
- A2 (side-effect blindness): operands are matched against the UNION
  of fs.read + fs.write scopes/rules with no notion of which operand
  is read vs written. `cp`/`mv`/`ln`/`chmod` under a read-only scope
  would pass the operand check and perform writes. Schemas must type
  operands per command (read-path vs write-path vs flag) and match
  each against the corresponding scope kind.
- A3 (bare-name residual, documented line 251-252, still real): bare
  names skip the check and resolve against the runner cwd. Narrowed
  by cwd scoping but not closed; schemas should resolve bare operands
  against the pinned cwd and check them like any other path.
- A4 (rule overlap): `_effective_limits` takes max-across-rules
  (documented intentional). Overlapping rules for one binary union to
  the loosest. G05 must decide the combination semantics for schemas
  (per-rule schema alternatives with explicit union vs tightest-wins)
  and prove no expansion: two rules must never authorize what neither
  authorizes alone.
- A5 (default-deny gap): any binary the policy names gets the generic
  treatment — unknown flags and `-exec`-style action flags are
  unchecked. Schemas must default-deny unknown flags per command.
- A6 (stale doc): `_check_shell_operands` docstring line 241 still
  says "on macOS the sandbox does not confine reads" — G03 closed
  that; update with the rewrite.
- Design direction (not yet started): per-command schema table
  (command → typed positional/flag grammar + side-effect class),
  policy names schema+version per rule, PDP validates the COMPLETE
  argv against the schema (no unchecked tails), cwd pinned + checked,
  unknown binary/flag → deny. One-shot path reuses the same
  validator (escalation must not bypass semantics).

## G05 — Semantic tool authorization: VERIFIED

A1 proven first: 4 tests written against the old heuristic failed with
the gate ALLOWING `--data=/outside/secret` (unknown long),
`-I/outside` (glued short), the narrowing shape, and `--color=` escape
through full dispatch — then the implementation turned them green.

What shipped (`src/safety_gate/schemas.py`, new, stdlib-only leaf):

- Per-command grammars for ls, wc, date, cat: typed flags (boolean /
  enum / read_path / write_path / opaque-string), typed positionals,
  arity bounds. The validator consumes EVERY token (combined shorts,
  `--long value`, `--long=value`, `-s value`, `-svalue`, `--`
  terminator) — no unchecked tails. No long abbreviations, no value
  for boolean flags, flag-looking values consumed getopt-faithfully.
- A1 closed: unknown flags deny (the `--data=` class); enum values
  reject smuggled paths (`--color=/outside/x` violates the enum);
  `-I` is correctly a glob pattern (a precision test pins `-I/out`
  ALLOWED — understanding, not slash-nuking).
- A2 closed: paths split read vs write; reads match fs.read scopes +
  rules, writes the fs.write side. No shipped command writes yet, so
  a `touch`-shaped test schema + monkeypatched table proves the kind
  split at the PDP (write under read-only scope denies "write scope").
- A3 closed: bare names resolve against the pinned cwd and are
  scope-checked; relative-without-cwd denies; bare `ls` models its
  implicit `.` read (denies without cwd, checks it with one). `date`
  bare needs no cwd (reads nothing) — the schema knows the difference.
- A4: analyzed, then fixed where real. The max-union allow-set was
  PROVEN equivalent to per-pair covering for threshold limits (v ≤
  min(max_r, max_s) ⟺ ∃ pair; recorded here as the proof), so the
  decision was sound — but attribution lied (rules[0]) and obligations
  spent pooled maxima (a 5s-rule action ran with the 60s budget: a
  real runtime expansion). Session evaluation is now a per-rule
  winner loop: first fully-covering rule attributed, covering scope
  attributed, obligations from the winning pair. Overlap tests pin
  attribution both sides + winner obligations + pooled denial text.
  No per-rule schemas (basename lookup, rule-independent) — mixing
  across rules is impossible by construction.
- A5 closed: unknown binary/flag → deny; `--help`/`--version` included
  as audited booleans; date is the audited intersection (-u, -R,
  +FORMAT): -s excluded (sets the clock), -f excluded (FILE on GNU,
  FORMAT on BSD — cannot be typed once), -d/-j/--date excluded.
- Date `-R` verified on both platforms (macOS probe + GNU manual
  knowledge); `--version` included though BSD errors on it
  (allowed-but-failed is the honest shape).
- Reason mapping: shape failures → NOT_ESCALATABLE (no ticket — no
  approval can interpret flags); scope failures → ARG_CONSTRAINT
  (ticket — paths are approvable). One-shot runs shape-without-scope
  (escalation's purpose IS out-of-scope paths; uninterpretable argv
  still dies at use, ticketless). CLI approve pre-checks shape
  (before the overlap probe, so refusals name the grammar).
- Bind unification (found during implementation): `oneshot_roots` and
  `for_action` link-parents used the same pre-G05 absolute-token
  heuristic — over-binding patterns (`-I /outside/x` bound /outside)
  and missing equals-form paths. Both now consume
  `schemas.shell_operand_paths` (grammar paths; heuristic fallback
  only under a bypassed PDP). Implicit-cwd reads excluded (cwd is
  bound directly; binding its parent would widen one-shots).
- `Decision.matched_schema` added (all constructions go through
  keyword helpers — safe); audit now answers "which grammar".
- A6 + spec staleness fixed with the rewrite ("macOS does not confine
  reads" + "one-shot bypasses operand checks" both false now).

Re-anchored, not weakened (verdicts preserved, reasons refined where
the mapping demands): metachar test +cwd (allowed, canary untouched),
bare-names test renamed (allowed), agent + naming relative-no-cwd
cases arg_constraint → not_escalatable (unapprovable → no ticket).
Every pre-existing shell argv in the suite was surveyed for grammar
compatibility before writing a line; forced-PDP tests bypass schemas
by construction (cat/coverage unaffected).

Tests: `tests/test_g05_semantics.py` (32: 5 A1/precision, 13 tokenizer
battery incl. test-only path-valued short, 5 per-command PDP, 1
unknown-binary, 1 kind-split, 4 overlap, 2 one-shot backstop, 2 bind
unification); `test_cli.py` +1 (hand-built shape-invalid ticket
refused at approve); `test_escalation.py` +1 assertion
(matched_schema on the approved-shell path).

- Local: `pytest -q` exit 0, `429 passed, 24 skipped` (was 396/24:
  +32 G05, +1 CLI). Skips unchanged (22 model + 2 platform).
- Run 48977706658 (commit 8899092): 4/4 SUCCESS, every job `429
  passed, 24 skipped` — first green exercise of the grammar on both
  platforms and both Pythons (BSD vs GNU flag intersection included).
  Zero new skips, zero weakened assertions; three tests re-anchored
  with verdicts preserved (metachar +cwd, bare-names rename, two
  relative-no-cwd reason refinements). G05 complete: heuristic
  operand checks replaced by typed grammars, complete argv validated
  (no unchecked tails), kind-typed scope, winner-loop limits with
  truthful attribution and obligations, bind derivation unified with
  the grammar, one-shot grammar backstop, default-deny throughout.

## G06 — Resource containment: IN PROGRESS (audit)

Audit 2026-12-12 (code-read + probes; implementation not started):

- B1 (memory): `tools/shell.exec_` buffers unbounded `communicate()`
  then truncates to 64K post-hoc — a flooding binary spikes child +
  parent RAM first. Fix: streaming capture, kill at cap. Executor's
  `communicate` is transitively bounded (runner JSON ≤ capped tool
  outputs + ≤1MB proposal echo) once B2 lands — no change needed.
- B2 (policy-value DoS): `max_bytes` has no ceiling — a 1GB policy cap
  means a 1GB read into RAM. Fix: 16 MiB effective ceiling clamped in
  the PDP (decisions + obligations). Reads truncate (can't know size
  up front); writes already bounded by the 1MB proposal cap.
- B3 (disk/actions): per-file append caps exist, but file COUNT and
  action COUNT are unbounded (empty files, audit growth ~1KB/action).
  Fix: per-session atomic check-and-reserve budgets (actions +
  write bytes) in the PEP pre-decision, durable per-session files
  (CLI processes are short-lived — memory counters would reset per
  action). Defaults: 10k actions, 256 MiB; policy-tunable via
  `defaults:`; new reason SESSION_BUDGET_EXHAUSTED (not escalatable).
  Session ids are operator-supplied → ledger filenames hashed unless
  safe (traversal test).
- B4 (rlimits): none anywhere. Fix: `rlimits.py` leaf (stdlib-only,
  child-safe) with preexec factory on executor + tool Popen: AS 512M
  (Linux only), FSIZE 256M, NPROC 64, CPU timeout+30/+60. Probed on
  macOS: NPROC enforced (EAGAIN), FSIZE enforced (EFBIG), AS refuses
  to even set (ValueError lowering) → skipped on darwin, documented.
  Best-effort per limit (backstop layer; timeout+killpg+caps don't
  depend on it); a getrlimit-echo test guards application per CI
  platform. Enforcement itself is the OS's documented job, not
  re-proven per platform except the two macOS probes above.
- B5 (small): `--token-file` reads unbounded (cap 64KB); dashboard
  `recent_loud` accumulates all loud records pre-slice (deque
  maxlen). CLI proposal path already double-bounded (argv + 1MB
  incremental pre-auth check); audit iteration already streams;
  `hours` growth (~70KB/year) reviewed-ok, left alone.
- Accepted, not fixed: post-kill reaping has no abandon-timeout
  (a D-state wedged child outlives userspace anyway; an untestable
  branch in the kill path is worse than the corner); relative-escape
  binds (pre-existing G03 shape, unchanged).

## G06 — Resource containment: VERIFIED

- B1 shipped (`tools/shell._communicate_bounded`): selector-drained
  stdout/stderr, non-blocking, 0.1s quantum against a monotonic
  deadline. Either stream crossing 64K SIGKILLs the group at once;
  memory held ≤ ~2×(cap+chunk) regardless of child output. Capped =
  failure (`output_capped`, "process killed"), like timeout — the old
  post-hoc truncation (buffer everything, then slice + still-ok) is
  gone with `_cap`. Timeout path preserved (deadline → killpg →
  timed_out), children reaped on every exit.
- B2 shipped (`EFFECTIVE_MAX_BYTES` = 16 MiB, clamped in all three
  limit paths): decisions, obligations, and denial text all see the
  ceiling. A 20MB file under a 1GB-cap rule executes and truncates at
  exactly 16 MiB (proven); writes past it were already impossible via
  the 1MB proposal bound.
- B3 shipped (`budgets.py` + PEP step 3b + policy `defaults:` keys +
  `SESSION_BUDGET_EXHAUSTED`, not in ESCALATABLE): atomic flock
  check-and-reserve of one action + proposed write bytes, before the
  PDP (denials spend: they write audit records). Over-counts on
  failure/crash (fail-closed, bounded by one action). Ledger names
  hashed unless path-safe; corrupt records reset (trusted state);
  week-idle files pruned best-effort. Defaults 10k actions / 256 MiB.
- B4 shipped (`rlimits.py` leaf + preexec on executor and tool Popen):
  FSIZE 256M + NPROC 512/1024 + CPU timeout+30/+60 both platforms, AS
  512M soft Linux-only (macOS refuses the set — probed). NPROC sized
  for uid-wide counting (64 would brick busy desktops — caught in
  design, not in CI). Best-effort per limit; a getrlimit-echo test
  pins application on every CI platform.
- B5 shipped: token-file 64KB cap (SystemExit, same shape as read
  errors); dashboard `recent_loud` deque(maxlen=25) during iteration
  (tracemalloc test: 3000 loud records peak < 1MB vs ~2MB before).
- Import-graph tests still green: rlimits/schemas leaves add no edges
  into trusted modules from child-side roots.

Tests: `tests/test_g06_resources.py` (14: stdout flood with elapsed
tripwire, helper direct (both streams + clean exit + timeout +
reaping on all), grandchild cleanup via pid files, rlimit echo both
platforms, PDP clamp, 16MB truncation dispatch, action/byte budget
exhaustion + no-ticket, denials-spend, traversal naming, corrupt
reset, idle prune, policy key parse/validate, dashboard tracemalloc);
`test_cli.py` +1 (token-file cap). First kill-path tests the suite
ever had (none existed).

- Local: `pytest -q` exit 0, `444 passed, 24 skipped` (was 429/24:
  +14 G06, +1 CLI). Skips unchanged (22 model + 2 platform).
- Run 48981735372 (commit 553de17): 2/2 macOS green + 2/2 Linux red
  on exactly one test (`test_a_timeout_reaps_grandchildren_too`):
  the SIGKILLed grandchild was a zombie unreaped by Docker's PID 1,
  so `kill(pid, 0)` succeeded — a test artifact, not a cleanup
  failure (reaping orphans is init's job; the gate guarantees kill,
  not reap). Fixed in the test (dead-or-zombie via /proc + ps,
  brief poll for async delivery, state in the failure message), no
  product change. Run 48982176684 (commit 6e84d7c): 4/4 SUCCESS,
  every job `444 passed, 24 skipped`. G06 complete: streaming caps
  with kill, 16MB ceiling, session budgets, rlimits both layers,
  descendant cleanup proven, small bounds closed.

## G07 — Audit/token integrity: IN PROGRESS (audit)

Audit 2026-12-12 (code-read; implementation not started):

- C1 (checkpoint rollback): `CheckpointStore.save` overwrites blindly
  and nothing binds the file to the log — restoring an older file
  re-opens truncation below it undetectably. Closable part: the CLI
  appends a signed attestation RECORD to the log at checkpoint time;
  verify fails when the file is older than the log's latest
  attestation. (File+log BOTH rolled back stays undetectable —
  needs the external anchor, correctly out of scope.)
- C2 (replay durability): spend/revoke/budget writes flush without
  fsync; new names without dir fsync. Fix: fsync every durable
  write, dir-fsync every new name (spend, revoke, budget, ticket
  save, checkpoint save, rotate's replace, audit-log creation).
- C3 (revocation race): check-then-use across dispatch (ms window).
  Fix: recheck immediately before `executor.run`; on revoked, write
  a superseding DENY record (same digest) and refuse. Residual: µs,
  documented (holding the lock across execution would be worse).
- C4 (key rotation): no ceremony exists — the loose-key error
  prescribes manual `init --force`. Fix: `gate keys rotate` (backup
  0600, fresh pair, re-attest checkpoint under the new key, audit
  event with key fingerprints). Works even when the old key is
  unloadable (backup moves bytes, never parses). Old tokens die by
  key mismatch (proven); tickets/spend/revoke (key-agnostic ids)
  survive correctly.
- C5 (redaction): fs.write 200-char previews + raw reprs + stderr[:512]
  + argv summaries land verbatim in the log — bearer JWTs writable
  into logged content. Fix: `redact()` (JWT shape, PEM-private,
  key=value secrets) at the single `_record` choke point. Tickets
  stay byte-exact (0600, operator-owned, needed for review —
  documented tradeoff); `digest()` still binds exact bytes.
- C6 (authz/execution split): records already separate (decision +
  outcome), but `GateResponse` has no `ok` — allowed+failed reads as
  success to the agent (`as_agent_message`) and exits 0 at the CLI.
  Fix: `ok: bool | None` (None = never ran), EXEC FAILED + rc 1,
  failure note in the agent message.
- Reviewed-ok, no change: `repair` semantics (torn-tail-only, refuses
  else — validated experimentally instead), `records()` streaming,
  ticket 0600, TTL-bounded replay window as the backstop, `hours`
  growth (prior goal).

## G07 — Audit/token integrity: VERIFIED

- C1 shipped (rollback bind): `attest_head` signs the head AND appends
  an EVENT_CHECKPOINT attestation record; `latest_attestation` picks
  the newest well-formed one (malformed skipped, signature NEVER
  trusted there); `verify_checkpoint` fails when the file is older
  than the log's latest valid attestation ("rolled back"), fails
  when the winner's signature is bad ("bind itself was forged").
  Append-then-save: a crash between record and file fails closed and
  heals on the next checkpoint re-run (proven). File+log BOTH rolled
  back stays undetectable — needs the external anchor, out of scope.
- C2 shipped (fsync every durable write, dir-fsync every new name):
  new `isolation.fsync_dir` (best-effort: exotic filesystems may
  refuse directory fds — file fsync is the process-crash cover);
  wired into spend + revoke appends, budget reserve, ticket save,
  checkpoint save, keypair create, key rotation moves, audit-log
  creation, and log-rotate's archive replace. Each path pinned by an
  fsync-counting test (wiring guard, honestly labeled — true
  power-loss tolerance needs fault injection, G09).
- C3 shipped (recheck-before-exec): `_permit` re-reads the revocation
  list immediately before `executor.run`; a mid-flight pull writes a
  SECOND decision record (same digest, allow-then-revoked — the truth)
  and the tool never runs. Residual µs documented in code (holding
  the lock across execution would stall incident response behind
  long tools — the worse trade).
- C4 shipped (`gate keys rotate` ceremony): refuses over a broken
  chain, corrupt checkpoint file, or uncheckpointed records (evidence
  first — re-sealing would bury it); moves the old pair aside
  UNPARSED into `rotated-<stamp>/` (0700, modes preserved), so
  rotation works on a loose-permissioned key that `load` refuses
  (proven); appends EVENT_KEY_ROTATION with backup name + old/new
  key SHA256 fingerprints; re-attests under the new key. Old tokens
  die by key mismatch through the real CLI path (proven: same
  proposal allows before, denies after). The loose-key error now
  names the command.
- C5 shipped (`redact.py` leaf + `_record` choke point): JWT shape,
  PEM-private blocks, key=value secrets scrubbed from a COPY of
  every decision and outcome body (digest still binds true bytes).
  Proven with a genuinely minted token in tool stderr. Tickets stay
  byte-exact (0600, operator-owned — the reviewer needs the true
  bytes; documented tradeoff, proven both directions).
- C6 shipped (authz/execution split): `GateResponse.ok: bool | None`
  (None = never ran); `as_agent_message` carries a failure note so
  the model cannot read an empty failed run as success; CLI prints
  EXEC FAILED and exits 1 on allowed+failed. Denial stays ok=None.

Tests: `tests/test_g07_integrity.py` (30: rollback alarm, crash-heal,
forged/malformed attestation, 8 fsync wirings, mid-flight recheck +
control, 5 rotation incl. unloadable-key + token-death + refusals,
redact unit + real-token stderr + ticket-exactness, ok-split x3).
PEP tests use a stub executor (no sandbox backend needed — nothing
skips). Two test bugs caught by the suite itself (JSON-escaped
marker, use-before-mint), fixed in the tests.

- Local: `pytest -q` exit 0, `474 passed, 24 skipped` (was 444/24:
  +30 G07). Skips unchanged (22 model + 2 platform).
- Run 48985266021 (commit 3373e47): 4/4 SUCCESS first try, every
  job `474 passed, 24 skipped`. G07 complete: rollback bind with
  fail-closed crash semantics, fsync on every durable write,
  recheck-before-exec, `keys rotate` ceremony, redaction at the
  single choke point, authz/execution split in response + CLI.

## G08 — Sandbox verification: IN PROGRESS (audit)

Audit 2026-12-12 (code-read + macOS probes; implementation not started):

- D1 (verify probes a synthetic spec, never the deployed one):
  `Backend.verify()` builds its own minimal spec; production runs
  under `for_action`-derived specs through the profile/command
  builders. A derivation/builder bug passes verify and fails open in
  production. (Independence tests cover enforcement behaviorally but
  not as a startup fail-fast nor the derivation pipeline as a unit.)
  Fix: `Sandbox.verify_deployed()` — run the probe under a
  for_action-derived, clamped spec; wire into `for_policy`.
- D2 (probe cannot tell enforcement from environment): every check
  maps ANY exception to "blocked" (missing fixture, broken probe
  API, and genuine refusal read identically); `read_outside` and
  `denied_read` are the SAME op on the SAME denied file (the
  default-vs-explicit distinction claimed in the comment is untested);
  network/signal/enumerate have no positive controls; Linux
  enumerate is vacuous (no `sysctl` libc symbol on modern glibc).
  Fix: errno-reporting probe + backend-appropriate expectations —
  macOS EPERM for every denial (probed: file/signal/net/exec all
  errno 1; missing file is ENOENT, cleanly distinct; sysctl
  rc=-1/EPERM; kill-self allowed); Linux ENOENT for unbound access
  (mechanism), ENETUNREACH for net (predicted — CI confirms),
  ESRCH for cross-namespace signal, /proc-based enumerate with
  parent-side positives (fixture read-back, loopback listener
  accept, host enumeration, self-signal). Split sibling
  (default-deny) from denied (explicit-deny).
- D3 (no check between spec build and exec): `for_action` runs the
  overlap guard but nothing validates the BUILT command/profile; a
  dropped deny or over-wide allow reaches the kernel. Fix:
  `Backend.preflight(spec)` — resolved+absolute roots, denies
  present, macOS profile text holds deny-default + per-denied
  denies + no root-broad allows, bwrap binds avoid denied subtrees
  + unshare flags present. Called in `for_action` (fail fast) and
  `executor.run` (every exec; refusal returns ok=False, never raises).
- Reviewed-ok, no change: the standing-spec default in
  `executor.run` (production always passes for_action; the default
  is what lets a test probe the DEPLOYED STANDING profile —
  preflight will cover it too); `verify()` message shape
  ("self-test check" — the passthrough negative test pins it).

## G08 — Sandbox verification: VERIFIED

- D2 shipped (errno-strict probe): every denial reports
  `blocked:<ERRNO>`; positives (runner import, write/read inside,
  self-signal) must succeed; ALLOWED vs wrong-errno vs missing
  report fail with distinct causes ("SUCCEEDED" / "not the OS
  refusing" / "probe is broken"). Sibling (default-deny) and
  forbidden (explicit-deny) are separate fixtures; network target
  is a parent-proven loopback listener (hermetic — no internet);
  enumerate is platform-split (sysctl-EPERM on macOS, /proc-hidden
  on Linux); parent-side controls (fixture read-back, listener
  self-connect, host enumeration) fail as environment, never as
  backend verdicts. macOS EPERM-everywhere probed (file/signal/
  net/exec errno 1; missing file ENOENT; sysctl rc=-1/EPERM;
  self-signal allowed). Linux file/signal predictions held in CI
  (ENOENT/ESRCH); network predicted ENETUNREACH but CI observed
  ECONNREFUSED (run 48986616999 — loopback routes locally with
  nothing answering in the empty namespace; sound with the parent
  listener proof) and the code was corrected to the observation.
  Probe pid/port moved
  to argv; `SAFETY_GATE_PROBE_PID` removed from the child env (was
  leaking the gate's parentage to every child).
- D1 shipped (`Sandbox.verify_deployed` + `for_policy` wiring):
  the probe runs under a for_action-derived, session-clamped spec —
  derivation pipeline proven on the machine at start. Deliberate
  limit, documented: derived denies are the real trusted paths and
  are never aimed at; tmp-forbidden exercises default-deny here,
  explicit-deny-vs-fixture stays in `backend.verify()`, denies'
  presence in the artifact is preflight's job.
- D3 shipped (`Backend.preflight`): roots absolute+normalized,
  denies non-empty, macOS profile holds deny-default + per-denied
  denies + no root-broad allows, bwrap keeps unshare flags + binds
  avoid denied subtrees both directions. Called in `for_action`
  (fail fast) and `executor.run` (every exec → ok=False refusal,
  never a spawn); PEP catches for_action failure as a
  sandbox_unavailable denial (no ticket), closing a traceback path
  out of dispatch.

Tests: `tests/test_g08_verification.py` (18: deployed-verify
behavioral + for_policy wiring, passthrough SUCCEEDED wording,
wrong-errno/missing-report discrimination via canned probe,
independent-fixtures behavioral, standing+derived preflight
pass, 7 preflight refusals incl. mangled-profile/command
subclasses, no-spawn executor refusal, dispatch-deny on
preflight failure). Preflight unit tests are pure string
building — run on both platforms with no backend.

- Local: `pytest -q` exit 0, `492 passed, 24 skipped` (was 474/24:
  +18 G08). Skips unchanged (22 model + 2 platform). Suite wall
  time 25s → 30s (verify_deployed spawns in CLI-driven tests).
- Run 48986616999 (commit 46965be): macOS 2/2 green, Linux 2/2 red
  on exactly one cause (442 identical occurrences): the network
  check predicted ENETUNREACH, CI observed ECONNREFUSED — the new
  failure message named actual-vs-expected, so diagnosis was one
  grep. Corrected to the observation (commit df465da, no test
  touched). Run 48986932659: 4/4 SUCCESS, every job `492 passed,
  24 skipped`. G08 complete: errno-strict deployed-profile checks
  with positive controls on both platforms, preflight before every
  exec, dispatch denies preflight failure.

## G09 — Security testing: IN PROGRESS (audit)

Audit 2026-12-12 (coverage run + probes; implementation not started):

- Baseline: parent-side coverage 89% (418/3681 stmts missed).
  `tools/fs.py` 63% is mostly a MEASUREMENT artifact — dispatch
  runs tools in the sandboxed child, invisible to parent coverage
  (append caps, truncation, EACCES are all tested child-side).
  Platform-exclusive lines (bwrap backend, Linux fd paths, AS
  rlimit) are covered on the other CI leg. Genuinely untested:
  write missing-parent refusal, ledger fault paths (below).
- F1 (ledger faults traceback out of dispatch — PROBED): garbage
  bytes in revoked-grants/spent-grants raise UnicodeDecodeError;
  deleted revoked-grants raises FileNotFoundError; unreadable
  budget store raises OSError — all escape `dispatch`, violating
  its totality. Fix: missing → empty (documented TTL-bounded
  tradeoff, symmetric with is_spent); undecodable → salvage with
  errors="replace" (intact entries still match); unrecordable
  (OSError) → fail closed (revoked True, spend False,
  budget-denial string). Availability + totality, not bypass.
- Gaps to close with batteries: no property tests (hypothesis
  absent — add to dev extras); no fault-injection tests; no
  adversarial-attacker-POV suite (token forgery shapes, redaction
  contract limits incl. depth-8 + case shape, history-rewrite vs
  checkpoint, dispatch totality over hostile inputs); concurrency
  missing revoke-visibility, budget exactness, checkpoint-save
  atomicity; normalize/policy/cli error branches want fuzz
  totality (only documented errors escape, never tracebacks).
- Skips (24, all environmental, all reasoned): 13 Ollama
  llama-guard (no local Ollama), 9 classifier weights (no
  torch/transformers), 2 platform (/proc on macOS; sysctl pair on
  Linux). No Ollama/torch locally — model-lane skips are hard
  environment blockers, out of scope since G01 (offline suite is
  the gate). Real sandbox tests execute on both platforms every
  run (session backend fixture, not skipped).

## G09 — Security testing: IMPLEMENTED (local green, CI pending)

Batteries (136 new tests: 135 pass + 1 platform skip locally):
`test_g09_properties.py` (18, hypothesis: token round-trips,
budget arithmetic, redaction idempotence, checkpoint monotonicity),
`test_g09_fuzz.py` (26: dispatch/loader/verifier totality + log-shape
fuzz with cross-viewer agreement), `test_g09_faults.py` (52:
OSError/codec/unreadable injection at every trust boundary +
viewer pins), `test_g09_tools_direct.py` (10: tools outside the
sandbox child, closing the parent-coverage blind spot),
`test_g09_adversarial.py` (25: attacker-POV forgery, redaction
limits, history-rewrite, dispatch totality), `test_concurrency.py`
+4 (revoke visibility, budget exactness, checkpoint atomicity),
`test_g08_verification.py` +1. `hypothesis>=6` added to dev extras;
`conftest.py` gains `make_stub_gate`/`stub_gate`.

Product bugs found BY the batteries (each failing-then-passing):
F1 ledger faults (missing→empty TTL-bounded, undecodable→salvage,
unrecordable→fail closed); symlink-loop RuntimeError escaping
normalize; ticket list/load TypeError on non-mapping JSON;
checkpoint-save fixed-tmp race; repair CR-split non-convergence;
verify AttributeError on non-dict lines; the viewer family —
`is_viewable_record`/`as_mapping` shared predicate, nested-guard
hardening (decision/proposal/signals/flags/checkpoint leaves,
effect format, flag join, ts escape), tolerant `scan()` reader
(binary per-line decode; strict `records()` kept for forensics),
verify RecursionError on pathological nesting.

Pinned, not fixed (documented limits): unknown-tool normalize
passthrough (PDP denies by name); redaction precision-over-recall
(lowercase PEM, depth>8, bare keys); tokens are bearers.

- Local: `pytest -q` exit 0, `627 passed, 25 skipped` (was
  492/24). The +1 skip is `test_g09_faults.py:118` (`/dev/full`,
  Linux-only — macOS has no /dev/full; must RUN on Linux CI).
  Coverage (src): 90% (379/3776 missed); dashboard 100%.
  Remaining misses are the audited blind spots (child-executed
  tool legs, Linux-only lines on this mac leg, model lane).
- Run 48993125360 (commit 82511cc): macOS 3.12 green; the other
  three red on two causes. (1) Both 3.11 jobs: SyntaxError at
  collection — `test_g09_adversarial.py:80` put `\"` escapes inside
  an f-string expression (3.12-only). Fixed by hoisting the bytes
  literal; repo-wide grep for backslash/nested-quote f-strings and
  other 3.12-only syntax came back clean (no 3.11 interpreter
  locally — CI is the proof). (2) Linux 3.12: exit 137 (OOM-killed)
  in `test_g09_faults.py` — the /dev/full test: reads from /dev/full
  yield infinite NULs with no newlines, so `try_spend`'s
  open-then-read-all loop accumulated one unbounded line until the
  killer fired. Root fix, not test surgery:
  `isolation.ensure_regular_file` (fstat-on-the-open-fd S_ISREG,
  OSError on refusal) wired into all five dispatch-path ledger
  reads (spend/try+is, revoke/add+consulted, budget reserve) —
  fail-closed per each method's documented semantics, loud OSError
  on the operator revoke path. The /dev/full test now pins
  immediate refusal (kept, Linux-only); the TRUE write branch gets
  a deterministic cross-platform proxy-fault test (ENOSPC at
  write, ledger byte-exact after); symlink-to-/dev/zero pins cover
  all five reads. Load-bearing proven locally by temporary revert:
  unguarded symlink test → exit 137 (same signature as CI).
  Residuals recorded: fifo-that-blocks-at-open (needs O_NONBLOCK
  surgery), audit-log-as-special-file (ESPIPE out of append /
  writes to /dev/zero silently discarded — trusted-state
  compromise shape, G02 non-goal, needs its own design decision).
- Run 48994207762 (commit 9b2fe6e): 4/4 SUCCESS. Linux
  3.11/3.12: `630 passed, 24 skipped`; macOS 3.11/3.12: `629
  passed, 25 skipped` (local macOS identical: 629/25). The delta
  is exactly the /dev/full refusal test: 0 skip mentions on Linux
  (runs), 1 on macOS (skipped, no /dev/full). G09 complete.

## G09 — Security testing: VERIFIED

136 new tests across six batteries (properties, fuzz, faults,
concurrency, tools-direct, adversarial), 11 product bugs found by
the batteries and fixed at root cause (F1 ledger faults, normalize
symlink-loop escape, ticket non-mapping TypeError, checkpoint-save
tmp race, repair CR-split, verify non-dict AttributeError, verify
nesting RecursionError, ledger device-file OOM, and the three-part
viewer family: shared shape predicate, nested-leaf guards,
tolerant scan reader), coverage src 90% with dashboard 100% and
audited blind spots, real sandbox tests on both platforms every
run, every skip reasoned and enumerated. No assertions weakened,
no bypasses, no hidden skips.

## G10 — Supply chain + CI: IN PROGRESS (audit)

Audit 2026-12-12 (read pyproject + ci.yml + pip freeze; tools
probed, implementation not started):

- E1 (floating resolution): every bound is a floor (`PyJWT>=2.8`,
  `cryptography>=42`, `PyYAML>=6`, `pytest>=8`, `hypothesis>=6`,
  `torch>=2.2`, `transformers>=4.40`, `setuptools>=68`). No
  lockfile; CI resolves fresh each run. Fix: pip-compile lockfile
  with hashes for `.[dev]` (what CI installs); pyproject floors
  stay the source of truth.
- E2 (floating actions): `actions/checkout@v4`,
  `actions/setup-python@v5`. Fix: pin both to commit SHAs.
- E3 (floating images): `python:3.11-bookworm`,
  `python:3.12-bookworm` tags (ci.yml's own comment defers
  digests to G10). Fix: pin digests via Hub API (docker daemon
  down locally — digest resolution over HTTPS instead).
- E4 (no gates): no lint, no type check, no vuln scan, no secret
  scan, no SBOM. Fix: ruff (0.17.6 local) + mypy (to install)
  with zero-findings CI jobs; pip-audit (2.9.0 local) on the
  lockfile; gitleaks (8.30.1 local) full-history scan + CI job;
  CycloneDX SBOM as a CI artifact (always fresh, never a rotting
  committed file).
- E5 (apt unpinned): `bubblewrap git sudo` float. Standard
  practice, documented: the image digest freezes the Debian
  snapshot, so names stay unpinned (exact-version pins rot on
  snapshot moves and add no integrity once the digest pins).
- Tooling: network OK (pip fetched six-1.17.0); ruff/pip-audit/
  gitleaks present; mypy + pip-tools + cyclonedx-bom to install.

## G10 — Supply chain + CI: VERIFIED

- E1 shipped (lockfiles): `requirements/dev.lock` (12 packages,
  project + dev extra) and `requirements/tools.lock` (ruff, mypy,
  pip-audit, cyclonedx-bom) via `pip-compile --generate-hashes`;
  pyproject floors stay the source of truth. Reproduced in a
  scratch 3.12 venv: `--require-hashes` install + `-e . --no-deps`
  → `test_tokens.py` 20 passed. CI installs locks on all jobs.
- E2+E3 shipped (pins): checkout@11d5960a, setup-python@a26af69b,
  gitleaks-action@ff98106e, upload-artifact@ea165f8d (SHAs via
  `gh api`, tags kept in trailing comments); images
  3.11-bookworm@sha256:44a0a523…, 3.12-bookworm@sha256:d1f53c76…
  (digests via Hub registry API — docker daemon down locally).
- E4 shipped (gates): ruff config (F/E4/E7/E9/UP/I/B/N/BLE/RUF100/S,
  target py311; no format gate — 63 hand-wrapped files, documented)
  from 186 findings to zero: auto-fixables applied, StrEnum proven
  by the unchanged suite tally, `_permit` executor precondition
  asserted, S-rules documented per site or scoped per-file-ignores
  (all reasons in pyproject). Caught mid-work: `--fix --select`
  deleted 17 load-bearing noquas (RUF100 vs disabled rules) —
  restored verbatim + re-verified zero. mypy config (3.11;
  ignores only for yaml stubs + absent optional torch/transformers)
  from 8 errors to zero. pip-audit clean on both locks (local +
  CI). Gitleaks: 8 raw hits triaged to 5 fingerprints (3 fake
  fixtures — `signature-fake-123`, `fake-key-bytes`, `s1` payload —
  + 1 FP across 2 commits); `.gitleaksignore` with regen docs.
  Caught mid-work: allowlist-only `.gitleaks.toml` REPLACES default
  rules (canary proved the gate worthless) — deleted, fingerprints
  used instead; canary re-verified firing. SBOM: CycloneDX from the
  lock (12 components) uploaded as a CI artifact, never committed.
- E5 (apt): names float by design, digest freezes the snapshot —
  documented in ci.yml.
- Run 48998175517 (commit 62f8af6): 5/5 SUCCESS first try —
  Linux 630/24 ×2, macOS 629/25 ×2, supply-chain with ruff clean
  + mypy 32 files + 2× audit clean + no leaks + `sbom` (16374B)
  and `gitleaks-results.sarif` artifacts present via API. G10
  complete: reproducible resolution, pinned CI, five supply-chain
  gates, SBOM per run, no undocumented suppressions.

## G11 — Independent verification + docs: VERIFIED

- Independent review (separate subagent reviewer, file:line
  evidence): 11 findings, 0 critical/high, 4 medium, 7 low. All 10
  actionable findings fixed at root cause; F9 stated as a residual
  (fd pins inode not bytes; memfd/fs-verity closers documented in
  `tools/shell.py`, threat-model §Executable substitution).
- Fixes (commit 281a627): F1 `_open_ledger_read` O_NONBLOCK +
  guard-before-lock with nested finally at all 5 ledger sites
  (`tokens.py`) — v1 left flock before the guard and Errno-45'd on
  macOS fifos, caught by the new tests; F2 widened `_refuse` catch
  (`pep.py`); F3 IsolationError→NOT_ESCALATABLE (`pep.py`); F4
  assert→explicit raise (`pep.py`); F5 Mapping guard (`pep.py`);
  F6 mac preflight write-overlap via `_sbpl_write_targets`
  (`sandbox.py`); F7 comment correction (`sandbox.py`); F8
  dashboard ValueError catch (`cli.py`); F10 `EXEC_HASH_MAX_BYTES`
  bound = authorize cap (`tools/shell.py`); F11 ELF/Mach-O magic
  check at normalize (`normalize.py`); `budgets.py` lock
  restructure.
- Regression battery `tests/test_g11_review.py`: 16 tests, each
  pinning one finding's fix (fifo tests SIGALRM-guarded so a
  regression errors instead of hanging); F7's explicit-deny
  discrimination is the only platform-conditional test
  (sandbox-exec is macOS-only): 16/16 on the macOS legs, 15
  passed + 1 reasoned skip on the Linux legs (offset by /dev/full,
  which runs on Linux and skips on macOS — hence uniform 645/25).
- F11 semantic fallout, migrated with verdicts preserved (no
  weakened assertions): `test_g05_semantics.py` 4 script targets
  → real binaries (`shutil.copy(CAT_BIN…)`); `test_g04_fs_races.py`
  over-limit fixture magic-prefixed (reaches the size check, not
  F11), substitution test authorizes a cat copy / substitutes a
  script, which-bytes-ran targets the system binary in place
  (macOS SIGKILLs copied platform binaries — probed: `cp
  /bin/cat /tmp/tcat` → Killed: 9, exit 137); `test_g06_resources.py`
  grandchild test → interpreter-argv shape (target SHELL_BIN, script
  as argv[1]); `test_isolation.py` likewise.
- Found while landing: `test_garbage_line_reports_never_raises`
  counterexample (`garbage=b'\x1c'`) — test-filter bug, not product:
  `bytes.strip()` is ASCII-only while `records()` skips on
  `str.strip()` (Unicode), and the test's own comment documents
  blank-skipping as design. Fix narrows the `assume()` to exactly
  what the reader skips (undecodable bytes stay in — they must
  report via the UnicodeDecodeError path, never raise). audit.py
  untouched by this mission (confirmed via `git diff --name-only`
  — pre-existing edge, newly explored by hypothesis).
- Docs: `docs/threat-model.md`, `docs/deployment.md`, `SECURITY.md`,
  `docs/spec.md` §8 update, `docs/verification-report.md` (method,
  4-leg tallies, per-goal bug list, §4 findings table, residuals,
  91/100 rating with rationale).
- Gates local: `./.venv/bin/python -m pytest -q --no-header -p
  no:cacheprovider` → 645 passed, 25 skipped (13 Ollama + 9
  classifier + 3 platform, each reasoned); `ruff check src tests`
  → All checks passed; `.venv/bin/mypy src/safety_gate` →
  no issues in 32 files. Exit codes 0 throughout.
- Run 49009299059 (commit 281a627): 5/5 SUCCESS — Linux 645/25
  ×2 (3.11: 89.65s, 3.12: 101.72s), macOS 645/25 ×2 (3.11:
  82.45s, 3.12: 76.82s), supply-chain green. G11 complete: review
  challenged, findings resolved with regression evidence, docs
  shipped, CI green, no unresolved critical/high findings.
