# Threat model: llm-safety-gate

Companion to [spec.md](spec.md) (§2 states the model; this file works it).
Every mitigation names the enforcing code and the tests that pin it; every
residual names what would close it. Evidence for Mission 1 claims lives in
[evidence-ledger.md](evidence-ledger.md).

## 1. Assets (what is defended)

| Asset | Where | Loss if taken |
|---|---|---|
| Signing key | `$HOME/keys` (0600, owner-only enforced at every load) | Attacker mints grants: total bypass |
| Session scopes | JWTs (short TTL) + spend/revocation ledgers | Replay / use-after-revoke |
| Audit log | `$STATE/audit.log` (hash chain + signed checkpoints) | History rewrite, undetectable abuse |
| Policy ceiling | operator-owned YAML (integrity-checked at load) | Privilege widening |
| Workspace files | agent's working trees | Read/write outside the grant |
| Host beyond the grant | everything else on the machine | Sandbox escape |

## 2. Actors

- **The model**: untrusted input source. Emits arbitrary proposals, including
  prompt-injected and multi-step shaped ones. Cannot mint, widen, or see the
  key for grants; its bytes are normalized, grammar-checked, scope-checked,
  and digest-bound before anything runs.
- **The operator**: trusted. Holds the key, approves escalations, signs
  checkpoints, rotates keys. A malicious operator is not modeled.
- **Local same-uid processes**: partially modeled. The gate defends the
  *agent-writable* surface (workspace, cwd, argv) against active races, but a
  same-uid attacker that can write the operator's 0700 state dir owns trusted
  state — that is the documented honesty boundary (G02), not a defended case.
- **The network**: the gate makes no network calls in its boundary path;
  model lanes call loopback-only services and are advisory-only.

## 3. Trust boundaries

1. **Model → gate** (`proposal.from_dict`, `normalize`, PDP): untrusted
   structured input → allow/deny. Default-deny at every layer; unknown
   tools, flags, binaries and uninterpretable argv all deny.
2. **Gate parent → sandbox child** (`sandbox.py`, `pep.py`): the child gets
   a per-action confinement spec (binds, denies, rlimits) plus exactly one
   job over a pipe. The child cannot reach keys, state, or out-of-grant
   paths; preflight re-validates the built artifact before every exec.
3. **Operator → gate** (CLI, key files, policy file): trusted but
   verified — modes checked at every load, overlap rejected at every start,
   checkpoint attestation detects rollback of the checkpoint file.
4. **Gate → audit log**: append-only in intent (0600 + hash chain +
   checkpoints); OS-level append-only (`chattr +a`, separate writer uid)
   is the documented deployment hardening, not yet a code control.
5. **Time**: TTLs bound replay windows; budgets bound sessions. Clock skew
   is not modeled (single host).

## 4. Attack surface and mitigations

### Proposal smuggling
Model-controlled JSON reaches `from_dict` (shape rejection), `normalize`
(canonicalization + cwd pinning + binary digest pinning), schema validation
(complete argv consumption, no unchecked tails), then PDP scope matching
(read/write kind split, winner-loop attribution). Residual: none known;
fuzz batteries (`test_g09_fuzz.py`, `test_g05_semantics.py`) pin totality.

### Executable substitution
Normalize pins `sha256` of the resolved binary; the grant digest binds it;
exec re-opens and re-hashes; Linux executes the hashed fd. Remainder: a µs
re-verification window on macOS (`verified-path`, stated in the exec report);
on both platforms the exec fd pins the inode, not the bytes — a writer to the
binary swapping content between re-hash and exec is not detected (G11 review
F9; closers: memfd execution or fs-verity, future work).

### Filesystem races
Open-then-verify on the fd (regularity, `nlink == 1`, fd-path reverse
lookup), `O_NOFOLLOW`, `O_NONBLOCK` against fifo hangs,
truncate-after-verify. Remainder: content-at-same-name swaps (µs, no escape
from authorized names).

### Token replay / revocation races
Single-use ledger + revocation list under `flock`, fsync'd, with recheck
immediately before exec (µs remainder, documented: holding the lock across
execution would stall incident response). TTLs bound the loss-of-file case.

### Audit tampering
Hash chain detects edits; checkpoints detect truncation; the attestation
record detects checkpoint-file rollback. Repair only removes a torn
*tail* and refuses anything else. Remainder: file+log rolled back together
(needs an external anchor); no OS append-only bit by default.

### Secret exfiltration via the log
Redaction at the single `_record` choke point (JWT/PEM/key=value,
precision over recall with pinned limits). Remainder: lowercase PEM,
depth>8 nesting, bare keys pass — pinned, not fixed.

### Resource exhaustion
Streaming 64 KiB output caps with kill, 16 MiB read ceiling, per-session
action/byte budgets, rlimits, descendant kill. Remainder: none known;
post-kill reaping has no abandon timeout (a D-state child outlives
userspace anyway).

### Sandbox escape / confinement failure
Per-action least-privilege specs, trusted-path denies on both backends,
errno-strict deployed-profile probes at startup, preflight before every
exec. A confinement failure denies (`sandbox_unavailable`), never runs
unconfined. Remainder: kernel/enforcement bugs are outside the model;
`verify()` probes the live backends rather than assuming them.

### Supply chain
Hash-pinned lockfiles, pinned CI (actions SHAs, image digests), ruff +
mypy + pip-audit + gitleaks gates, per-run CycloneDX SBOM. Remainder:
PyPI compromise of a *pinned* artifact is detected (hash mismatch), not
prevented; base-image CVEs arrive via digest updates.

## 5. Explicitly out of scope

- Malicious operator; compromised host kernel; same-uid trusted-state
  writes; clock manipulation; side channels; model jailbreak-proofing;
  confidentiality of tool outputs from the model; cross-session
  correlation (P2); MCP/tool poisoning; multi-provider campaigns.
