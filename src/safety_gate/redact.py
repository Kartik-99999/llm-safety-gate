"""Sensitive-data redaction for audit records.

The log keeps what review needs — and file content previews, raw model
output, tool stderr, and argv summaries can carry bearer credentials. A
JWT the agent echoes into a file would otherwise land verbatim in a
200-char preview, readable by anyone with log access, forever. So every
audit body passes through here before it is sealed: known-secret shapes
are replaced, everything else is untouched.

Three patterns, each chosen for precision over recall:

- JWTs (`eyJ...eyJ....`): the gate's own bearer tokens are exactly this
  shape, and almost nothing else is. An agent that pastes a token into
  logged content must not mint a second copy in the log.
- PEM private blocks: `-----BEGIN ... PRIVATE KEY-----` through the END
  line. Public keys are harmless and stay.
- `key=value` secrets: a value following `password`, `passwd`,
  `secret`, `api_key`/`apikey`, or `auth_token`/`token` across `:`/`=`
  (optional whitespace/quotes). The key name stays (reviewers see
  *that* a password was set); only the value goes.

What redaction is NOT: a DLP guarantee. Novel secret shapes pass
through — the file's promise is that THESE shapes never do, determinably.
`digest()` still binds the exact bytes, so integrity is untouched:
review loses secret values, never the ability to confirm them.

Stdlib-only, by design: the PEP calls it on the log path, and the
proposal/ticket path deliberately does NOT (tickets stay byte-exact for
operator review — 0600, operator-owned, documented in the G07 note).
"""

from __future__ import annotations

import re
from typing import Any

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_PEM_PRIVATE = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY-----[^-]*-----END [^-]*PRIVATE KEY-----",
    re.DOTALL,
)
_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|auth[_-]?token|token)"
    r"(\s*[:=]\s*[\"']?)([^\s\"',;}]+)"
)

REDACTED = "\u27e8redacted\u27e9"


def redact_text(text: str) -> str:
    """Replace known-secret shapes in one string. Pure, total."""
    if not isinstance(text, str):
        return text
    redacted = _JWT.sub(REDACTED, text)
    redacted = _PEM_PRIVATE.sub("-----BEGIN PRIVATE KEY " + REDACTED + "-----",
                                redacted)
    redacted = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}",
                              redacted)
    return redacted


def redact_body(body: Any, _depth: int = 0) -> Any:
    """Walk an audit body redacting every string. Returns a redacted COPY
    (callers keep their unredacted originals); depth-bounded so a hostile
    or accidental cycle nests safely — audit bodies are shallow, and past
    depth 8 values pass through rather than recursing forever."""
    if isinstance(body, str):
        return redact_text(body)
    if isinstance(body, dict):
        if _depth >= 8:
            return dict(body)
        return {k: redact_body(v, _depth + 1) for k, v in body.items()}
    if isinstance(body, (list, tuple)):
        if _depth >= 8:
            return list(body)
        return [redact_body(v, _depth + 1) for v in body]
    return body
