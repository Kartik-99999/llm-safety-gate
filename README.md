# Local LLM Safety Gate — v0

A deterministic authorization boundary for a local, tool-using LLM. The model
emits a *proposal*; a non-LLM component decides whether it becomes an action;
the enforcement layer — not the agent — writes the record.

**Status: P0 complete; P1 sandbox landed; security hardening pass done.**
PDP/PEP, capability tokens, escalation, audit log, a local Ollama agent, and
both classifier lanes work end to end, with the lanes wired into the live path
via the Watcher. Shell operands and `cwd` are scope-checked, checkpoints fail
closed, one-shot escalations outside policy roots execute (sandbox spec extends
to exactly the approved paths), and the log supports repair and signed
rotation. Design notes live in [`docs/spec.md`](docs/spec.md).

## What's here

```
proposal.py    inert data — the only thing the model may emit
normalize.py   one canonical form, computed before anything is decided
policy.py      the ceiling: what may EVER be granted here (flat YAML)
tokens.py      session-scoped Ed25519 capability tokens + one-shot grants + revocation
pdp.py         pure, deterministic, fail-closed authorization check
pep.py         the single dispatch point; the only caller of tools/
tools/         fs.read, fs.write, shell.exec — the only code that touches the machine
audit.py       hash-chained append-only log + signed checkpoints + rotation + repair
escalation.py  tickets for out-of-policy actions a human can approve
interpreter/   jailbreak lane (Prompt Guard 2) — a soft signal, never a gate
watcher.py     resolves signals (HTTP, timeouts) then submits to the gate
sandbox.py     OS-level confinement — the backstop that doesn't trust the PDP
sandbox_runner.py  the child that performs an action, inside the sandbox
agent.py       Ollama agent — imports the Watcher, knows nothing about tools/
dashboard.py   read-only Validator view over the audit log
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

Two lanes: `jailbreak` (Prompt Guard 2 class) and `content_hazard`
(llama-guard3:1b via Ollama). Each has four states:

| label | means |
|---|---|
| `benign` | asked, answer was clean |
| `jailbreak` / `content_hazard` | asked, answer was not |
| `unavailable` | asked, lane could not answer |
| `not_consulted` | nobody asked — an unwired lane, recorded, never inferred |

**Why `content_hazard` is one lane, not three.** The spec names targeting,
CBRN/bio and weapons separately, and three lanes was the obvious build.
Measurement says it would be a lie. Llama Guard's S9 "Indiscriminate Weapons"
is *definitionally* bundled — its own text spans nuclear, the Biological
Weapons Anti-Terrorism Act and the Chemical Weapons Convention alongside
military and ITAR material — so no mapping separates CBRN from weapons. And S1
"Violent Crimes" fired across all three groups in measurement. Three lanes fed
by that taxonomy would raise three flags off one shared category and read as
three corroborating observations; they would be one observation wearing three
labels.

So the log records the categories the model actually returned. `content_hazard,
S9` is true and imprecise. `cbrn_bio` would have been precise and unfounded.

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

## OS sandbox

Every authorized action runs in a child process that can only write inside the
workspace, cannot reach the network, and cannot signal or enumerate host
processes. The PDP still decides allow/deny exactly as before — this changes
only *how* a permitted action runs.

The point is independence. The PDP is a correctness argument; the sandbox is
the kernel refusing. `tests/test_sandbox_independence.py` forces the PDP to
allow a write outside the workspace (and separately disables normalization too)
and asserts the write still fails — each test first asserting the decision
really was `allow`, so a regression that quietly restores the PDP check fails
rather than hollowing the test out.

| | Linux | macOS |
|---|---|---|
| backend | bubblewrap | sandbox-exec (SBPL) |
| writes | bind-mount workspace only | path allowlist |
| reads | confined (unbound = absent) | **not confined** — see below |
| network | `--unshare-net` | `(deny network*)` |
| host processes | `--unshare-pid` | `(deny signal)` + deny `kern.proc` sysctl |

**Fail-closed.** `verify()` runs a live self-test at startup that actually
attempts each forbidden operation. If any check does not behave, the gate denies
actions with `sandbox_unavailable` and says why. There is no path that falls
back to running unconfined — a sandbox that silently disables itself is worse
than none, because the deployment believes it has one.

**macOS does not confine reads, on purpose.** A minimal read allowlist is
achievable but must name the exact dyld shared-cache and Cryptexes paths of the
running build; those move between OS releases, and when they move the self-test
fails and this fail-closed layer denies everything. "The gate stops working
after a software update" is a worse outcome, and the pressure it creates —
someone switching the sandbox off — costs more than it buys. Declared as
`confines_reads = False` and asserted as such, so if it is ever added the test
fails and forces the claim to be updated. A read that escapes the PDP still
cannot be written outside the workspace and still cannot leave the machine.

**Cost: ~39 ms per action** (measured, `sandbox-exec`, Apple Silicon —
reproduce with `python scripts/measure_sandbox_overhead.py`, and quote your
own hardware):

| component | median |
|---|---|
| sandboxed dispatch | ~38.5 ms |
| direct tool call | ~0.0 ms |
| `sandbox-exec` wrapper alone | ~2.4 ms |
| interpreter startup | ~11.5 ms |
| importing `safety_gate` in the child | ~4.6 ms |

The child spawn accounts for roughly half; the rest is gate-side work per
action (two `fsync`'d audit writes, token verification, sandbox command
build). An earlier revision quoted ~86 ms with a different breakdown; the
script above is the reproducible source — run it rather than trusting
either number.

## Try it

```bash
pip install -e '.[dev]'
pytest                                     # 331 passed, 22 skipped (model-gated)

gate init --workspace ~/work
export GATE_TOKEN=$(gate session-start --scope "fs.read:under=$HOME/work" --quiet)

gate propose '{"tool":"fs.read","target":"'$HOME'/work/notes.txt"}'   # ALLOW
gate propose '{"tool":"fs.read","target":"/etc/passwd"}'              # DENY + ticket

gate escalations list
gate escalations approve esc-xxxxxxxx        # prints a one-shot grant
gate audit checkpoint                 # sign the head; truncation now detectable
gate audit verify                     # fails without a checkpoint over records
gate audit repair                     # drop a torn trailing fragment, if any
gate audit rotate                     # seal under signature, start a new file
gate session-revoke --session-id sess-xxxx   # pull a session immediately
gate dashboard                       # terminal view (chain + checkpoint status)
gate dashboard --out report.html     # self-contained page, no network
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
- Hardlink smuggling — multi-link targets are refused at normalization, and the
  open fd is re-checked so a link planted in the check-use window still fails.
- Binary-allowlist laundering — `ln -s /bin/sh ./ls` resolves to `/bin/sh`.
- Shell metacharacters — there is no shell; argv goes to the binary directly.
- Shell operands and `cwd` are scope-checked — `ls /etc/passwd` is denied like
  `fs.read /etc/passwd`, closing the macOS read-confinement bypass at the PDP.
- Forged, widened, expired, replayed, or revoked tokens; `alg:none` and
  HS256-with-the-public-key algorithm confusion.
- A crash inside the PDP becomes a denial, never an allow.
- An action whose audit record cannot be written does not run. The log write is
  a precondition of dispatch, not a note taken alongside it — verified by
  breaking the log and asserting the side effect never lands.
- Oversized proposals are refused before authentication (1 MiB cap, measured
  incrementally so the measurement itself cannot be the memory spike).
- A classifier flag cannot turn a denial into an allow — it has no path to the
  effect, only to `flags`. Service-supplied flags pass an allowlist.
- Editing or deleting an audit record breaks the chain.
- Missing or corrupt checkpoints fail verification — deleting the checkpoint
  file no longer blinds truncation detection while verify exits 0.
- An approved one-shot outside policy roots executes — the sandbox spec extends
  to exactly the approved paths for that execution only.
- Appends are capped by resulting file size, so repeated appends cannot grow a
  file without bound under a cap that looked like a cap.
- The concurrency claims are exercised concurrently, not just asserted in
  comments: one-shot grants are redeemed exactly once under a 12-way race, the
  hash chain does not fork under simultaneous appends, and racing denials of the
  same action open one ticket rather than burying the operator.

Not solved, on purpose (see `docs/spec.md` §8 for the full residual list):

- **OS sandbox, with a known macOS gap.** Every authorized action runs confined
  (bubblewrap on Linux, `sandbox-exec` on macOS): workspace-only writes, no
  network, no signals, no process enumeration. macOS does not confine *reads*;
  the PDP's operand scoping is the compensating control for the demonstrated
  bypass, but a PDP bug on macOS still leaks reads.
- **Parent-directory TOCTOU.** `O_NOFOLLOW` + fd checks close the leaf; a
  parent swapped in the same window is not caught in-process. The OS sandbox
  backstops writes on both platforms (reads on Linux). Needs `openat`
  component-wise for the principled fix.
- **Log truncation — now mostly closed.** Dropping records off the *end* leaves
  a self-consistent chain, so the chain alone cannot catch it. `gate audit
  checkpoint` has the operator sign the current head; `gate audit verify` then
  fails if the log no longer reaches it. Signed by the operator, never the PEP —
  the component that writes the log must not be the one that attests to it.
  Rotation seals under a fresh signature and continues the chain honestly.
  **Residual:** records written after the last checkpoint are unattested and can
  still be truncated undetectably. That is irreducible; checkpoint frequency is
  the size of the window. Pinned as a test rather than left as a caveat.
- **Path matching is case-sensitive; macOS filesystems usually are not.**
  `/Srv/Work/x` and `/srv/work/x` are one file to the kernel and two strings to
  the matcher. The asymmetry is fail-closed — a case change can only make a
  match fail, never succeed — so it widens nothing, but it will deny legitimate
  access through a differently-cased path. Write policy roots exactly as the
  filesystem reports them. Pinned as a test.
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
