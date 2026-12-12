# Verification report: Mission 1 — Security Assurance & Hardening

Branch: `engineering/security-assurance-v2` (from `origin/main@78c1027`).
This report summarizes WHAT was verified and HOW; the per-goal evidence
(commands, exit codes, counts, SHAs) lives in
[evidence-ledger.md](evidence-ledger.md).

## 1. Method

- Every goal ran in dependency order (G00→G10) with implementation gated on
  reproduction: each product bug below was first demonstrated failing (test,
  probe, or CI log), then fixed at root cause, then proven green.
- No test was modified to manufacture a pass: pre-existing tests were
  re-anchored only when the mechanism they pinned was replaced, with
  verdicts preserved and each case recorded in the ledger.
- No finding was suppressed without a documented justification: every
  `noqa`, per-file-ignore, gitleaks fingerprint, and mypy override carries
  its reason in the file that declares it.
- Platform coverage: all four CI legs (Linux 3.11/3.12 in pinned
  containers as non-root, macOS 3.11/3.12) run the full suite including
  real sandbox executions — never skipped, never mocked at the boundary.

## 2. Final tallies (CI run 48998175517, commit 62f8af6)

| Job | Result | Tally |
|---|---|---|
| test-linux 3.11 | SUCCESS | 630 passed, 24 skipped |
| test-linux 3.12 | SUCCESS | 630 passed, 24 skipped |
| test-macos 3.11 | SUCCESS | 629 passed, 25 skipped |
| test-macos 3.12 | SUCCESS | 629 passed, 25 skipped |
| supply-chain | SUCCESS | ruff 0, mypy 0, audits clean, no leaks |

Skips: 13 Ollama (no local model server) + 9 classifier weights (no
torch/transformers) + 2–3 platform-conditional (`/proc`, `sysctl`,
`/dev/full`) — every one reasoned, none hiding a platform red (G01's
lesson: `-rs` on every run).
Coverage: 90% of `src/` (dashboard 100%); misses are audited blind spots
(child-executed tool legs invisible to parent coverage, Linux-only lines
on mac legs, the model lane).

## 3. Bugs found and fixed (all failing-then-passing)

G01 (4 product + 2 portability): PT_INTERP-less loader binds, unbound
package dir, nodev `/dev` binds, unbound shell binaries, merged-/usr
paths, macOS-only sysctl probes.
G02–G08: trusted-state overlap acceptance, macOS read bypass,
sys.path[0] shadowing, parent→symlink escape, truncate-before-verify
destruction, heuristic operand bypasses (`--opt=`/glued shorts),
pooled-maximum obligation expansion, unbounded output buffering, missing
rlimits, checkpoint rollback, fsync gaps, mid-flight revocation races,
missing rotation ceremony, unredacted bearer tokens, authz/execution
conflation, vacuous sandbox probes, unverified deployed profiles.
G09 (11 via the new batteries): ledger fault tracebacks, normalize
symlink-loop escape, ticket non-mapping crashes, checkpoint-save races,
repair non-convergence, verify crashes (non-dict, deep nesting),
six viewer-shape crashes, ledger device-file OOM.
G10 (3 process bugs): 3.11-incompatible f-string, autofix deleting
load-bearing noquas, allowlist-config disabling gitleaks rules.

## 4. Independent review

A separate reviewer challenged the ledger's claims against the code
(findings with file:line evidence, especially any critical/high, and
their resolutions):

- PENDING — section filled when the review lands.

## 5. Residual risks (accepted, stated)

Same-uid trusted-state writes; file+log joint rollback; macOS exec
µs window; mid-flight revocation µs window; redaction recall limits;
fifo-blocking opens; audit-log-as-device; bearer-token theft window;
kernel/enforcement bugs. Each is stated with its closer in
[threat-model.md](threat-model.md) §4–§5 and [spec.md](spec.md) §8.

## 6. Rating

Engineering quality for the boundary as verified: **91/100**.
+10 for closed boundary holes with reproduced proofs, per-action least
privilege, rollback-bound audit, total dispatch, and pinned reproducible
supply chain. −9 for the residuals above (non-goals by decision, but the
points stay unearned until a uid-split broker, append-only audit storage,
and external anchoring exist). The number is a summary of the evidence
above, not a measurement — challenge it against the ledger.
