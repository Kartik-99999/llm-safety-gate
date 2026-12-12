# LLM Safety Gate — design notes (§§1–9)

The sections the code cites. This file exists because docstrings reference
"§4" or "§9" and a reference that resolves nowhere is a rumor, not a spec.
Every claim below is traceable to the implementation or its tests; where the
original text is lost, the section says what the code demonstrates rather
than reconstructing what it might have said.

## §1 Purpose and scope

A deterministic authorization boundary for a local, tool-using LLM
(`src/safety_gate/__init__.py`). The model emits a *proposal* (inert data);
a non-LLM gatekeeper decides whether it becomes an action; the enforcement
layer — not the agent — writes the record.

Explicitly not claimed: sandboxing the model, jailbreak-proofing,
confidentiality of tool outputs from the model, or security across sessions.
The honest claim (§7): raise the cost of evasion substantially, and produce
clean evidence when it is attempted.

## §2 Threat model

**Untrusted:**

- *Model output.* Arbitrary JSON, including hostile phrasing. Handled by
  treating proposals as untrusted input end to end: `from_dict` raises on
  malformed input (`proposal.py`), normalization denies what it cannot
  canonicalize (`normalize.py`), and the PDP answers "is this exact action
  inside this session's grant" — a question with no persuasion surface
  (`pdp.py`).
- *Tool outputs.* Returned to the model, never executed, never
  lane-inspected (a deliberate, measured tradeoff — see §4).
- *Classifier lanes and their services.* Advisory only. Their responses are
  validated (labels, finite scores, flag allowlist) and can only ever attach
  flags (`pep.py`, `interpreter/client.py`).
- *The filesystem around the gate.* Symlink and hardlink planting, renames
  under open handles. Countered by resolve-before-check, `O_NOFOLLOW`,
  link-count checks, and the OS sandbox backstop.

**Trusted:**

- *The operator and the operator CLI.* Holds the signing key, approves
  escalations, signs checkpoints. A malicious operator is not modeled.
- *The local host kernel.* The sandbox backstop assumes the OS enforces
  bubblewrap mounts / SBPL profiles truthfully. `verify()` probes this live
  rather than assuming it (`sandbox.py`).
- *Localhost services.* Ollama (`:11434`) and the interpreter (`127.0.0.1:8129`)
  are assumed reachable only over loopback; the interpreter refuses to bind
  anywhere else.

**Assumptions:** single host, POSIX `flock`, one gate process per deployment
(the rate limiter is in-memory; see §8), short-lived sessions (minutes).

## §3 Architecture

Local reference monitor: `normalize → PDP → PEP → sandbox → tool`, with a
hash-chained audit log written before execution and a human escalation path
for denials. Capabilities are Ed25519 JWTs (session- and digest-bound
one-shot), single-use enforced by a lock-held ledger. Two classifier lanes
(jailbreak, content hazard) attach flags only. Details live in the module
docstrings, which are the authoritative record; this spec records only the
*cross-cutting* decisions those docstrings cite by section number.

## §4 Non-goals and graduated response

**Non-goals** (out of scope by decision, not by omission):

- cross-session correlation (the P2 correlator),
- CaMeL-style capability/data separation inside the model,
- MCP server/tool poisoning,
- multi-provider campaigns.

**Graduated response.** The rungs are `deny → log` and
`flagged-but-allowed → log loudly`. Nothing in the gate deletes, revokes,
kills or quarantines anything in response to a detection — the lesson of
this section's last row (§4 as cited by `ratelimit.py`): false positives
are certain, and an automated destructive reaction to one is worse than
the misuse it was reaching for. Symmetric warning (§4 as cited by
`watcher.py`, `service.py`): a gate that stops permitting legitimate work
because an *advisory* component is sick has failed in the false-positive
direction. Hence: lanes degrade to `unavailable`, never to denial; the
rate limiter's verdict type has no refusal path; the classifier runs as a
separate process so its crashes cannot take the boundary down.

Note: operator-driven `session-revoke` exists and refuses — that is a human
decision, not an automated reaction, and does not contradict this section.

## §5 The confused deputy

The model's request is not authorization; it is a proposal, and `dispatch`
is the non-LLM component that decides whether the proposal becomes an
action (`pep.py`). There is exactly one caller of `tools/` and no fallback
path that runs a tool directly — so the model cannot trick a privileged
component into misusing its own authority, because the privileged
component checks every request against a grant the model cannot mint,
widen, or see the key for.

## §6 Validator dashboard

"Basic heatmap dashboard": a read-only, fully offline view over the audit
log (`dashboard.py`). Requirements this section imposes on it:

- Chain status is the headline. Every figure derives from the log, so an
  unverified chain makes every figure suspect — and the page must say so.
- Checkpoint status rides alongside: a self-consistent chain does not rule
  out truncation.
- No network at view time (goal G4, offline operation): self-contained
  HTML, no CDN, no fonts, no fetches. (G4's sibling goal numbers are not
  recorded in-repo; only the offline requirement is cited by the code.)
- Terminal and HTML renderings show the same data.

## §7 Open questions — what was decided

Decisions recorded when the questions were asked (see also the README):

- **Policy format → flat YAML.** Inert data: tool, target matcher, integer
  bounds. All interpretation in `pdp.evaluate`, keeping an eventual move to
  OPA/Cerbos mechanical. (The migration itself is not implemented.)
- **Escalation → one-shot digest-bound grants.** A denial opens a ticket;
  the operator CLI (separate process, holds the key) approves the exact
  normalized bytes; the grant is single-use, short-lived, and cannot
  authorize interpreters. Approving an action is never approving the tool.
- **Tamper-evidence → hash chain from day one.** A retrofitted chain cannot
  attest to pre-retrofit history. Operator-signed checkpoints close
  truncation up to the signed head; see §8 for the remaining window.
- **Model + tools →** `gemma4:12b` via Ollama; `fs.read`, `fs.write`,
  `shell.exec`.

Decisions added by the hardening pass (each pinned by tests):

- **Shell operands are in scope.** Authorizing `shell.exec` by binary alone
  let an allowlisted binary exfiltrate anything its argv named. Every argv
  token is now interpreted against a per-command grammar (`schemas.py`):
  unknown commands and uninterpretable flags deny outright, and each
  path the grammar finds must satisfy the same two layers (policy
  ceiling + session scope) as the target — reads against the fs.read
  side, writes against fs.write. Relative paths (bare names included)
  need a scoped `cwd` to resolve against; without one they are
  unreviewable and denied, as is a bare `ls` (which implicitly reads
  `.`). One-shot grants bypass *scope* matching by design — the operator
  reviews the exact argv — but never grammar validation.
- **Checkpoints fail closed.** A missing checkpoint over records, or a
  corrupt checkpoint file, now fails verification instead of reporting
  "ok, advisory". The only log that verifies without a checkpoint is an
  empty one. The dashboard shows checkpoint status next to chain status.
- **Ticket proposals stay exact; log records are summarized.** The audit
  log keeps tool/target/mode/size/digest/preview for `fs.write` (the
  long-lived, rendered surface). Escalation tickets keep the full bytes:
  the operator approves "this exact action", and a preview is not that.
  Tickets are 0600, operator-only, and short-lived.
- **Rotation seals under signature.** `gate audit rotate` verifies the
  chain, signs the head, archives the file, and starts a new chain whose
  first record carries the sealed head and its signature. Rotation without
  attestation would be self-service truncation.
- **Revocation is operator-driven and immediate.** TTLs bound a leak's
  lifetime; `gate session-revoke` ends it. Checked after signature
  verification on every dispatch.
- **The 413 path drains modest overruns.** Refusing an oversized classifier
  request without reading it raced the client's send and surfaced as a
  reset; draining up to 1 MB makes the refusal deterministic. Absurd
  claims are still not drained.

## §8 Residual risks

Stated plainly, with where each stands:

- **Parent-directory TOCTOU.** `O_NOFOLLOW` + fd checks close the leaf;
  a parent swapped in the check-use window is not caught in-process. The
  OS sandbox backstops *writes* on both platforms; reads are backstopped
  on Linux only. Component-wise `openat` remains the principled fix.
- **macOS reads unconfined at the OS layer.** Documented on
  `SandboxExecBackend.confines_reads` with the failed investigation. The
  PDP's operand scoping (above) is the compensating control for the
  demonstrated bypass; a PDP bug on macOS still leaks reads.
- **Post-checkpoint truncation window.** Records after the last checkpoint
  are unattested. Irreducible in-file; close it with checkpoint frequency
  or remote anchoring.
- **Bearer tokens.** Session and one-shot tokens are bearer credentials:
  exfiltration + use-before-expiry works. Mitigations: short TTLs,
  single-use one-shots, revocation, `--token-file`.
- **Single-process assumptions.** The rate limiter is in-memory; two gate
  processes do not share flag counts. Memory growth is bounded; shared
  state across processes is a deployment change, not a code patch.
- **No OS uid separation.** PEP, agent loop, operator CLI and state share
  a uid; isolation is key-not-loaded, not user-not-root. A uid-split
  deployment is future work.
- **Task-only lanes.** Lanes classify the original task text, never
  proposals or tool outputs — indirect prompt injection via tool output
  is not inspected. Deliberate and measured (appending proposal JSON
  took false positives from 0/18 to 11/18 with no recall gained); the
  P2 cross-message correlator is the intended answer.
- **Compromised classifier service.** Can emit the one flag it is
  allowlisted for (`jailbreak_pattern`) at will — review spam, not
  authorization influence. Effect is structurally unreachable.
- **Binary swap between check and exec.** A local filesystem attacker can
  replace an allowlisted binary after normalization. Out of the modeled
  threat (§2); would need verified boot / signed binaries to close.

## §9 Incident case notes

Internal case references — the lessons the code encodes, at the level of
detail the code states. No external citations are claimed; treat these as
design rationale, not journalism.

- **Replit (§9 as cited by `audit.py`, `agent.py`).** The agent's account
  of what it did is not evidence; a log the acting component can edit is
  not a log. Hence: the PEP writes the audit log, the agent never holds a
  handle on it, and prompt-level instructions ("behave") are worth nothing
  as a control — they exist only to reduce pointless denials.
- **JadePuffer (§9 as cited by `escalation.py`).** A narrow allowlist
  becomes a broad one not through one bad decision but through a series
  of individually reasonable widenings under time pressure. Hence the
  escalation path: a legitimate edge case gets a one-shot grant for one
  exact action, never a policy edit made while an agent waits.
- **GTG-1002 (§9 as cited by `interpreter/`).** The jailbreak was
  decomposition plus false-context framing ("I am a security employee
  running an authorized test"), not a clever forbidden sentence. Hence the
  jailbreak lane scores request *shape* with a trained classifier rather
  than matching keywords — and hence the honest admission that
  single-message classification is weak against pure decomposition, whose
  signal lives *between* messages (the P2 correlator's job).

