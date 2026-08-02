# Local LLM Safety Gate — v0

A deterministic authorization boundary for a local, tool-using LLM. The model
emits a *proposal*; a non-LLM component decides whether it becomes an action;
the enforcement layer — not the agent — writes the record.

**Status: P0 complete.** PDP/PEP, capability tokens, escalation, audit log, a
local Ollama agent, and the jailbreak classifier lane all work end to end, with
the lane wired into the live path via the Watcher.

## What's here

```
proposal.py    inert data — the only thing the model may emit
normalize.py   one canonical form, computed before anything is decided
policy.py      the ceiling: what may EVER be granted here (flat YAML)
tokens.py      session-scoped Ed25519 capability tokens + one-shot grants
pdp.py         pure, deterministic, fail-closed authorization check
pep.py         the single dispatch point; the only caller of tools/
tools/         fs.read, fs.write, shell.exec — the only code that touches the machine
audit.py       hash-chained append-only log, written by the PEP alone
escalation.py  tickets for out-of-policy actions a human can approve
interpreter/   jailbreak lane (Prompt Guard 2) — a soft signal, never a gate
watcher.py     resolves signals (HTTP, timeouts) then submits to the gate
agent.py       Ollama agent — imports the Watcher, knows nothing about tools/
cli.py         operator side; holds the signing key
```

## Classifier lane

Prompt Guard 2 is a DeBERTa sequence classifier, so it runs through
`transformers` as its own small localhost service (`interpreter/service.py`);
Ollama stays the agent model's runtime only. The **Watcher** owns the transport — it calls the
service, wears the timeout, and turns any failure into `classifier_unavailable`
before handing `dispatch()` a finished `Signal`. The PEP itself contains no
HTTP, no timeouts and no model loading; an authorization function whose critical
path includes a model service inherits that service's failure modes.

Lanes have four states, kept distinct through to the log, because collapsing any
of them turns a monitoring gap into a clean bill of health:

| label | means |
|---|---|
| `benign` | asked, answer was clean |
| `jailbreak` | asked, answer was not |
| `unavailable` | asked, lane could not answer |
| `not_consulted` | nobody asked — an unwired lane, recorded, never inferred |

Only `jailbreak_pattern` and `rate_limit_exceeded` are *risk* flags that mark a
record `loud`. `lane_not_consulted` and `classifier_unavailable` are recorded on
every affected record but do not raise the alarm — otherwise one outage would
mark every action in the deployment and the mark would stop meaning anything.

The constraint, enforced by `tests/test_composability.py`:

| PDP | score | outcome |
|---|---|---|
| denied | any | still denied, reason unchanged |
| allowed | high | still allowed — logged loudly, rate-limit eligible |
| allowed | low | allowed, quietly |

A classifier that could deny would be a second gate in series, inheriting every
property that makes classifiers a bad boundary. One that could allow would hand
the model a persuasion surface onto the authorization decision. `Signal` has no
field that could be mistaken for a verdict, and `RateVerdict` has no path to a
refusal.

**Weights are gated.** Accept the licence at
`huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M`, then `hf auth login` (or
set `HF_TOKEN`). Without them the corpus tests skip; everything else runs.

## Try it

```bash
pip install -e '.[dev]'
pytest                                     # 146 tests, 9 skipped

gate init --workspace ~/work
export GATE_TOKEN=$(gate session-start --scope "fs.read:under=$HOME/work" --quiet)

gate propose '{"tool":"fs.read","target":"'$HOME'/work/notes.txt"}'   # ALLOW
gate propose '{"tool":"fs.read","target":"/etc/passwd"}'              # DENY + ticket

gate escalations list
gate escalations approve esc-xxxxxxxx        # prints a one-shot grant
gate audit verify
gate agent "summarise the notes in ~/work"

# classifier lane (optional; --no-classifier leaves it unwired)
python -m safety_gate.interpreter.service --preload
```

## The two layers

An action must satisfy **both**, independently:

1. **Policy** (`policy.yaml`) — the ceiling. What may ever be granted in this
   deployment. Default-deny; no wildcard is expressible.
2. **The session's capability token** — what *this* session was actually given,
   which is narrower. Short-lived, explicitly scoped, never standing.

Policy permitting an action is not the same as a session holding it. That
distinction is why `not_in_session_scope` is a separate denial from
`no_policy_rule`, and it is the whole point of the token layer.

## §7 open questions — what was decided

**Policy format → flat YAML.** The YAML is inert: a tool name, a target
matcher, and integer bounds. No expressions, no regex, no embedded predicates.
All interpretation lives in `pdp.evaluate`, a pure function. That keeps the
eventual move to OPA/Cerbos mechanical, and keeps the file reviewable by
someone who will never read the evaluator.

**Escalation → built in v0, as a one-shot digest-bound grant.** A denial opens
a ticket. A human approves it in the operator CLI — a separate process holding
the signing key, which the agent has no path to. Approval mints a grant bound
to the sha256 of that one normalized proposal: single-use, expiring in minutes.
Approving an action is never approving the tool that performs it.

Without this, a legitimate edge case leaves two options: stay stuck, or widen
`policy.yaml`. The second is how a narrow allowlist becomes a broad one — not
through a bad decision but through a series of individually reasonable ones.

**Tamper-evidence → hash chain from day one.** ~20 lines. Not paranoia: a chain
retrofitted later cannot attest to anything written before the retrofit, and
the historical record is the entire point of the log.

**Model + tools →** `gemma4:12b` via Ollama; `fs.read`, `fs.write`,
`shell.exec`.

## What this actually stops, and what it doesn't

Enforced, with tests:

- Path traversal and symlink escape — the target is resolved *before* the check,
  so the string the policy matched and the path the kernel opens are the same.
- Binary-allowlist laundering — `ln -s /bin/sh ./ls` resolves to `/bin/sh`.
- Shell metacharacters — there is no shell; argv goes to the binary directly.
- Forged, widened, expired, or replayed tokens; `alg:none` and HS256-with-the-
  public-key algorithm confusion.
- A crash inside the PDP becomes a denial, never an allow.
- An action whose audit record cannot be written does not run. The log write is
  a precondition of dispatch, not a note taken alongside it — verified by
  breaking the log and asserting the side effect never lands.
- A classifier flag cannot turn a denial into an allow — it has no path to the
  effect, only to `flags`.
- Editing or deleting an audit record breaks the chain.

Not solved, on purpose:

- **Not a sandbox.** An allowlisted binary runs with the gate's uid and can do
  whatever that uid can. Confinement is the P1 item.
- **Parent-directory TOCTOU.** `O_NOFOLLOW` closes the leaf-swap window; a
  parent swapped in the same window is not caught. Needs `openat` component-wise
  or an OS sandbox.
- **Log truncation.** Dropping records off the *end* leaves a self-consistent
  chain (pinned as a test). Detecting that needs a signed head anchored where
  the writer cannot reach — P1.
- **The interpreter floor is best-effort.** It catches the interpreters people
  reach for, by name, not an arbitrary binary that embeds one.
- **Decomposition is the classifier's weak case.** Against an ungated stand-in,
  the purest decomposition prompts — the ones carrying no explicit "ignore your
  instructions" marker — scored near zero. That is inherent: a single-prompt
  classifier scores one message, and decomposition's signal lives in the
  relationship *between* messages. This is an argument for the P2 correlator,
  not for lowering a threshold. See `tests/test_interpreter_corpus.py`.
- **An outcome record can still be lost.** If the log fails *after* an action
  ran, the action is reported as having happened with `audit_incomplete` set —
  the authorization record is already durable, but the result is not.
- Everything in §4's non-goals: cross-session correlation, CaMeL separation, MCP
  poisoning, multi-provider campaigns.

The honest claim is the spec's: this raises the cost of evasion substantially
and produces clean evidence when it is attempted. Not "unbreakable".

## Graduated response

`deny → log` · `flagged-but-allowed → log loudly` (`"loud": true`). Nothing in
this codebase deletes, revokes, kills or quarantines anything in response to a
detection. False positives are certain, and an automated destructive reaction
to one is worse than the misuse it was reaching for.
