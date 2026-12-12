"""Session-scoped capability tokens.

A token answers one question: *what was this session actually granted?* It is
not an identity and it is not a login. There is no such thing as a standing
token here — every one carries an explicit scope and a short expiry, and the
holder of a token cannot widen it.

Two token types:

  session  — minted when a session starts, carries a list of scope entries,
             lives for minutes.
  oneshot  — minted by a human approving a specific escalation. Bound to the
             sha256 digest of one exact proposal, single-use, lives for a
             couple of minutes. Approving an action must never be the same
             thing as approving the tool that performs it; that distinction is
             the whole difference between escalation and privilege creep.

Signed with Ed25519, not HMAC. With a shared secret, anything able to *verify*
a token can also *mint* one, so a compromised PDP could grant itself whatever
it liked. Here the broker holds the private key and the PDP holds only the
public key.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jwt

from .decision import DenyReason
from .isolation import ensure_regular_file, fsync_dir
from .policy import ARG_CONSTRAINTS, KNOWN_TOOLS, Policy, TargetMatcher

ISSUER = "safety-gate/session-broker"
ALGORITHM = "EdDSA"

SESSION = "session"
ONESHOT = "oneshot"


class GrantError(Exception):
    """A token could not be turned into a usable grant. Always fail-closed:
    every caller maps this to a denial, never to a pass-through."""

    def __init__(self, reason: DenyReason, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class ScopeEntry:
    """One capability this session holds.

    Narrower than, or equal to, some policy rule. The session asks for what it
    needs at start; policy caps what it is allowed to ask for.
    """

    tool: str
    target: TargetMatcher
    args: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"tool": self.tool}
        out.update(self.target.as_dict())
        if self.args:
            out["args"] = dict(self.args)
        return out

    @classmethod
    def from_dict(cls, raw: Any, where: str = "scope") -> ScopeEntry:
        if not isinstance(raw, dict):
            raise GrantError(DenyReason.INVALID_GRANT, f"{where}: must be a mapping")
        tool = raw.get("tool")
        if tool not in KNOWN_TOOLS:
            raise GrantError(
                DenyReason.INVALID_GRANT, f"{where}.tool: unknown tool {tool!r}"
            )
        try:
            target = TargetMatcher.from_dict(
                {k: v for k, v in raw.items() if k in ("exact", "under")}, where
            )
        except Exception as exc:  # policy.PolicyError and friends
            raise GrantError(DenyReason.INVALID_GRANT, f"{where}: {exc}") from exc

        args_raw = raw.get("args") or {}
        if not isinstance(args_raw, dict):
            raise GrantError(DenyReason.INVALID_GRANT, f"{where}.args: must be a mapping")
        permitted = ARG_CONSTRAINTS[tool]
        for key, value in args_raw.items():
            if key not in permitted:
                raise GrantError(
                    DenyReason.INVALID_GRANT, f"{where}.args: unknown constraint {key!r}"
                )
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise GrantError(
                    DenyReason.INVALID_GRANT,
                    f"{where}.args.{key}: must be a positive integer",
                )
        return cls(tool=tool, target=target, args=dict(args_raw))


@dataclass(frozen=True)
class Grant:
    """A verified token. Constructing one of these means the signature checked
    out and the clock agrees; it does not mean any particular action is
    permitted. That is still the PDP's call."""

    typ: str
    session_id: str
    jti: str
    issued_at: int
    expires_at: int
    scopes: tuple[ScopeEntry, ...] = ()
    digest: str | None = None
    policy_fingerprint: str | None = None

    @property
    def is_oneshot(self) -> bool:
        return self.typ == ONESHOT

    def as_dict(self) -> dict[str, Any]:
        return {
            "typ": self.typ,
            "session_id": self.session_id,
            "jti": self.jti,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "scopes": [s.as_dict() for s in self.scopes],
            "digest": self.digest,
            "policy_fingerprint": self.policy_fingerprint,
        }


def policy_fingerprint(policy: Policy) -> str:
    """Records which policy a token was minted under. Advisory only — the PDP
    re-checks the live policy on every call, so a stale fingerprint is a signal
    for the audit log, not an authorization input."""
    material = repr([r.as_dict() for r in policy.rules]).encode()
    return hashlib.sha256(material).hexdigest()[:16]


def _covers(broad: TargetMatcher, narrow: TargetMatcher) -> bool:
    """Is every target `narrow` can match also matched by `broad`?

    Conservative: when in doubt, False. This runs at mint time as a fail-fast
    check. It is not the security boundary — the PDP independently re-checks
    both the policy rule and the scope entry on every single call, so a token
    minted under a policy that later narrowed is still caught at runtime.
    """
    for value in narrow.exact:
        if not broad.matches(value):
            return False
    for root in narrow.under:
        if root in broad.under:
            continue
        if any(root.is_relative_to(b) for b in broad.under):
            continue
        return False
    return bool(narrow.exact or narrow.under)


def check_against_policy(policy: Policy, scopes: tuple[ScopeEntry, ...]) -> None:
    """Refuse to mint a session token asking for more than policy permits."""
    if not scopes:
        raise GrantError(
            DenyReason.INVALID_GRANT,
            "a session token must carry at least one scope entry; a token that "
            "grants nothing should not be minted",
        )
    for i, scope in enumerate(scopes):
        candidates = policy.rules_for(scope.tool)
        if not candidates:
            raise GrantError(
                DenyReason.INVALID_GRANT,
                f"scope[{i}]: policy has no rule permitting tool {scope.tool!r}",
            )
        covering = [r for r in candidates if _covers(r.target, scope.target)]
        if not covering:
            raise GrantError(
                DenyReason.INVALID_GRANT,
                f"scope[{i}]: no policy rule for {scope.tool!r} covers targets "
                f"{scope.target.as_dict()}",
            )
        for rule in covering:
            for key, ceiling in rule.args.items():
                requested = scope.args.get(key)
                if requested is not None and requested > ceiling:
                    raise GrantError(
                        DenyReason.INVALID_GRANT,
                        f"scope[{i}].args.{key}={requested} exceeds the ceiling "
                        f"of {ceiling} set by rule {rule.id!r}",
                    )


def mint_session_token(
    policy: Policy,
    scopes: list[ScopeEntry],
    private_key: Any,
    ttl_seconds: int | None = None,
    session_id: str | None = None,
    now: int | None = None,
) -> tuple[str, Grant]:
    scopes_t = tuple(scopes)
    check_against_policy(policy, scopes_t)

    ttl = ttl_seconds if ttl_seconds is not None else policy.session_ttl_seconds
    if ttl <= 0 or ttl > policy.session_ttl_seconds:
        raise GrantError(
            DenyReason.INVALID_GRANT,
            f"requested ttl {ttl}s outside the permitted range (1.."
            f"{policy.session_ttl_seconds}s)",
        )

    now = int(time.time()) if now is None else now
    sid = session_id or f"sess-{secrets.token_hex(6)}"
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "sub": sid,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "typ": SESSION,
        "scope": [s.as_dict() for s in scopes_t],
        "pol": policy_fingerprint(policy),
    }
    token = jwt.encode(claims, private_key, algorithm=ALGORITHM)
    return token, _grant_from_claims(claims)


def mint_oneshot_token(
    policy: Policy,
    session_id: str,
    proposal_digest: str,
    private_key: Any,
    ttl_seconds: int | None = None,
    now: int | None = None,
) -> tuple[str, Grant]:
    """Mint a grant for exactly one proposal. Called only by the operator CLI
    after a human approves an escalation — never from the agent's process."""
    if not isinstance(proposal_digest, str) or len(proposal_digest) != 64:
        raise GrantError(
            DenyReason.INVALID_GRANT, "proposal_digest must be a sha256 hex digest"
        )
    ttl = ttl_seconds if ttl_seconds is not None else policy.escalation_ttl_seconds
    if ttl <= 0 or ttl > policy.escalation_ttl_seconds:
        raise GrantError(
            DenyReason.INVALID_GRANT,
            f"requested ttl {ttl}s outside the permitted range (1.."
            f"{policy.escalation_ttl_seconds}s)",
        )

    now = int(time.time()) if now is None else now
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "sub": session_id,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "typ": ONESHOT,
        "digest": proposal_digest,
        "pol": policy_fingerprint(policy),
    }
    token = jwt.encode(claims, private_key, algorithm=ALGORITHM)
    return token, _grant_from_claims(claims)


def _grant_from_claims(claims: dict[str, Any]) -> Grant:
    typ = claims.get("typ")
    scopes: tuple[ScopeEntry, ...] = ()
    if typ == SESSION:
        raw_scope = claims.get("scope")
        if not isinstance(raw_scope, list) or not raw_scope:
            raise GrantError(
                DenyReason.INVALID_GRANT, "session token carries no scope entries"
            )
        scopes = tuple(
            ScopeEntry.from_dict(s, f"scope[{i}]") for i, s in enumerate(raw_scope)
        )
    elif typ == ONESHOT:
        digest = claims.get("digest")
        if not isinstance(digest, str) or len(digest) != 64:
            raise GrantError(
                DenyReason.INVALID_GRANT, "oneshot token carries no valid digest"
            )
    else:
        raise GrantError(DenyReason.INVALID_GRANT, f"unknown token type {typ!r}")

    return Grant(
        typ=typ,
        session_id=str(claims["sub"]),
        jti=str(claims["jti"]),
        issued_at=int(claims["iat"]),
        expires_at=int(claims["exp"]),
        scopes=scopes,
        digest=claims.get("digest"),
        policy_fingerprint=claims.get("pol"),
    )


def verify_token(token: str, public_key: Any, now: int | None = None) -> Grant:
    """Verify signature, issuer and expiry, then parse the scope.

    `algorithms` is pinned to EdDSA explicitly: leaving it open is the classic
    alg-confusion foothold, where an attacker re-signs with `none` or with the
    public key treated as an HMAC secret.
    """
    if not isinstance(token, str) or not token:
        raise GrantError(DenyReason.INVALID_GRANT, "no capability token presented")
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            leeway=0,
            options={
                "require": ["exp", "iat", "nbf", "jti", "sub", "iss"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_iss": True,
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise GrantError(DenyReason.GRANT_EXPIRED, "capability token has expired") from exc
    except jwt.InvalidTokenError as exc:
        raise GrantError(DenyReason.INVALID_GRANT, f"invalid capability token: {exc}") from exc

    grant = _grant_from_claims(claims)
    # PyJWT honours exp itself; this is a second, explicit check for the case
    # where a caller passes an injected clock (tests, replay analysis).
    if now is not None and now >= grant.expires_at:
        raise GrantError(DenyReason.GRANT_EXPIRED, "capability token has expired")
    return grant


def _ensure_private_file(path: Path) -> None:
    """Create `path` with 0600 if missing. State files that name live grants
    get the same treatment as keys and audit logs from birth."""
    if path.exists():
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    fsync_dir(path)


def _open_ledger_read(path: Path):
    """Open a ledger for reading without blocking on fifos.

    Plain `open(path, "r")` is `O_RDONLY`, which blocks on a fifo with no
    writer — before `ensure_regular_file` ever runs, hanging dispatch
    instead of failing closed (G11 review F1). `O_NONBLOCK` makes the
    open itself non-blocking (a no-op for subsequent reads on regular
    files); the regularity guard then refuses the fifo. Callers keep
    their existing `except OSError` fail-closed branches.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        return open(fd, encoding="utf-8", errors="replace", closefd=True)
    except BaseException:
        os.close(fd)
        raise


class SpendLedger:
    """Records which one-shot grants have been used.

    Single-use has to be enforced somewhere stateful; a JWT cannot express it.
    Kept deliberately dumb — an append-only file of spent jtis under an
    exclusive lock. If this file is lost, one-shot grants become replayable
    until they expire, which is why their TTL is minutes.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _ensure_private_file(self.path)

    def try_spend(self, jti: str) -> bool:
        """Atomically claim `jti`. True if this call claimed it, False if it
        was already spent — or if the claim could not be recorded, which
        fails the same way on purpose: an unrecorded claim must never
        read as available. Undecodable bytes are salvaged, never fatal:
        intact lines still match, destroyed ones cannot equal a jti."""
        try:
            fh = open(self.path, "a+", encoding="utf-8", errors="replace")
        except OSError:
            return False
        with fh:
            # Guard before lock: flock raises on some non-regular files
            # (fifos on macOS: Errno 45), so the refusal precedes it; the
            # inner finally only unlocks a lock actually acquired — even
            # LOCK_UN raises on a fifo (G11 review F1).
            try:
                ensure_regular_file(fh)
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.seek(0)
                    for line in fh:
                        if line.strip() == jti:
                            return False
                    fh.write(f"{jti}\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                    return True
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                # Written bytes may or may not have landed; either way the
                # claim is dead — a partial line can never equal a full jti
                # on a later read, and a landed one reads as spent.
                return False

    def is_spent(self, jti: str) -> bool:
        if not self.path.exists():
            return False
        try:
            fh = _open_ledger_read(self.path)
        except OSError:
            # Unreadable is not unspent: fail closed. (A deletion racing
            # the exists() check lands here too — also closed, the safe
            # side for a single-use grant.)
            return True
        with fh:
            # Guard before lock (see try_spend): the inner finally only
            # unlocks a lock actually acquired.
            try:
                ensure_regular_file(fh)
                fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
                try:
                    return any(line.strip() == jti for line in fh)
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                return True


class RevocationList:
    """Operator-pulled sessions and grants.

    TTLs bound the lifetime of a leaked token, but "wait for expiry" is not
    an incident response. The operator revokes by session id (kills every
    grant in the session, including one-shots) or by single jti, and the PEP
    checks this list after verifying the signature: a revoked token is
    cryptographically valid and still refused. Same shape as the spend
    ledger — an append-only file under a lock — because it has the same
    concurrency story, and the same lost-file tradeoff: if the file is
    gone, nothing reads as revoked until sessions expire, which is why
    TTLs stay short. (Loss of the *ability to read* it, as opposed to
    the file itself, fails closed instead — see `revoked`.)
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _ensure_private_file(self.path)

    def revoke_session(self, session_id: str) -> None:
        self._add(f"session:{session_id}")

    def revoke_grant(self, jti: str) -> None:
        self._add(f"jti:{jti}")

    def _add(self, entry: str) -> None:
        # errors="replace": a damaged file must not make revocation itself
        # raise — the operator pulling a session mid-incident needs the
        # write to land, not a codec traceback. (Write failures still
        # raise to the CLI, loudly: a revoke that did not land must not
        # read as done.)
        with open(self.path, "a+", encoding="utf-8", errors="replace") as fh:
            # Guard before lock (see try_spend): flock raises on some
            # non-regular files, and the refusal must precede it. Loud
            # OSError either way — the operator-path contract. The
            # finally only unlocks a lock actually acquired.
            ensure_regular_file(fh)
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.seek(0)
                for line in fh:
                    if line.strip() == entry:
                        return
                fh.write(f"{entry}\n")
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def revoked(self, session_id: str, jti: str) -> bool:
        """Fault semantics, because this runs on the dispatch path, which is
        total: a missing file reads as empty (same TTL-bounded tradeoff the
        spend ledger documents — nothing recorded, nothing revoked);
        undecodable bytes are salvaged (intact entries still match);
        an unreadable file fails closed (cannot consult the blocklist,
        so refuse). Never raises."""
        if not self.path.exists():
            return False
        try:
            fh = _open_ledger_read(self.path)
        except OSError:
            return True
        with fh:
            # Guard before lock (see try_spend): the inner finally only
            # unlocks a lock actually acquired.
            try:
                ensure_regular_file(fh)
                fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
                try:
                    entries = {line.strip() for line in fh
                               if line.strip()}
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                return True
        return f"session:{session_id}" in entries or f"jti:{jti}" in entries
