# Security policy

## Supported versions

Only the current `main` branch is supported. Security fixes land as regular
commits with regression tests; no backport branches are maintained.

## Reporting a vulnerability

Open a **private** report via the repository's Security tab
(`Security → Report a vulnerability`). Include:

- the component and version/commit,
- a minimal reproduction (proposal, policy, commands),
- what you expected to be denied and what was allowed instead.

Do not open public issues for suspected bypasses, escapes, or audit-tampering
weaknesses. You will get an initial assessment within 7 days.

## What the gate promises

The gate is a deterministic authorization boundary between an LLM agent and
its tools. Its promises, each pinned by tests and CI gates:

- **Default-deny**: unknown tools, flags, binaries, and uninterpretable
  input are refused, never passed through.
- **Least privilege per action**: every execution runs under a sandbox spec
  derived from its own grant, re-validated before every exec.
- **Tamper-evident audit**: hash-chained log, operator-signed checkpoints
  with rollback binding, torn-tail-only repair.
- **Fail-closed faults**: damaged ledgers, missing sandboxes, and exhausted
  budgets deny; dispatch never tracebacks and never runs unconfined.

The full model is [docs/threat-model.md](docs/threat-model.md); residual
risks are stated there and in [docs/spec.md](docs/spec.md) §8. In brief:
same-uid DAC plus OS sandboxing is what is achieved — a uid-split signing
broker, OS append-only audit storage, and external checkpoint anchoring are
documented future work, not current claims.

## Hardening your deployment

See [docs/deployment.md](docs/deployment.md) for layout, permissions,
rotation, checkpoint cadence, and monitoring. Minimum viable posture:

1. `gate init` refuses unsafe layouts — do not `--force` past it.
2. Keep keys owner-only; rotate on any looseness (`gate keys rotate`).
3. Checkpoint after every session worth keeping.
4. Verify on a schedule (`gate audit verify`); alert on non-zero exit.
5. Install dependencies from `requirements/dev.lock` (`--require-hashes`).
