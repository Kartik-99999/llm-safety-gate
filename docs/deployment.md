# Deployment guide

How to run the gate so its guarantees hold. Every MUST below maps to an
enforced check or a stated residual in [threat-model.md](threat-model.md).

## 1. Layout

```
$GATE_HOME/
  keys/        # signing keypair, 0700 dir / 0600 files
  state/       # audit.log, ledgers, tickets, budgets (0700, repaired each start)
  workspace/   # agent working trees (policy scopes point here)
policy.yaml    # operator-owned ceiling (must not be group/other-writable)
```

- Keys, state, policy, and workspace MUST NOT overlap in either direction.
  `gate init` and every start refuse overlapping layouts (exit 2) — do not
  bypass with `--force`.
- The policy file MUST live outside every writable root (replacement via
  rename needs only directory write). Policy-in-workspace deployments are
  refused.
- Never place `$GATE_HOME` under the Python environment (`sys.prefix`) or
  the editable source tree: runtime binds would re-expose trusted state.

## 2. Installation

```sh
python -m venv .venv
.venv/bin/pip install --require-hashes -r requirements/dev.lock
.venv/bin/pip install --no-deps -e .
```

- Install from the lockfile. Floating `pip install -e '.[dev]'` resolves
  unpinned floors and is not a reproducible deployment.
- Requires Python 3.11+ on macOS (Sandbox) or Linux (bubblewrap). The gate
  probes its backends live at startup and refuses to run unconfined.

## 3. Keys

- `gate init` mints the Ed25519 pair with 0600 modes. Modes are verified at
  *every load*, not just at creation.
- If a key is ever group/other-readable, its bytes may be copied: chmodding
  back is theater. Run `gate keys rotate` (moves the old pair aside
  unparsed, mints fresh, re-attests the checkpoint, logs fingerprints).
- Old tokens die by key mismatch after rotation; tickets and ledgers
  (key-agnostic ids) survive.

## 4. Sessions and budgets

- Mint short-lived session tokens (default TTL 15 min) with the narrowest
  scopes that cover the task. One-shots are single-action, digest-bound,
  single-use.
- Defaults cap each session at 10k actions / 256 MiB of writes
  (tunable via policy `defaults:`). Budgets are durable and multi-process
  safe; exhaustion denies with `SESSION_BUDGET_EXHAUSTED` (not escalatable).
- Revoke leaked sessions immediately (`gate session-revoke`); TTLs are the
  backstop, not the response.

## 5. Audit and checkpoints

- `gate audit verify` is the only verdict: exit 0 with `chain intact`, or
  investigate. Run it on a schedule; alert on anything else.
- `gate audit checkpoint` after every session worth keeping. The
  attestation record binds the checkpoint file to the log — restoring an
  older checkpoint file raises the rollback alarm instead of silently
  re-opening truncation.
- `gate audit repair` removes one torn *tail* only. If it reports
  `nothing to repair` on a broken log, that log is evidence of tampering:
  copy it aside before doing anything else.
- For high-value deployments: `chattr +a` the audit log (Linux) and anchor
  checkpoint hashes externally (append-only store, transparency log).
  File+log rolled back *together* is otherwise undetectable.

## 6. Monitoring

- Alert on: `verify` non-zero, `sandbox_unavailable` denials (confinement
  regressed — nothing ran, but find out why), budget exhaustion spikes,
  revocation volume, `loud` audit records (the dashboard surfaces these).
- The dashboard (`gate dashboard`) is a viewer, not a verifier: its chain
  headline tells you whether its figures are trustworthy.

## 7. Upgrading

- Pull, reinstall from the lockfile, run the suite, re-verify the log.
  State formats are append-compatible; keys and tickets survive upgrades.
- Review the SBOM artifact on each release run for new dependencies.
