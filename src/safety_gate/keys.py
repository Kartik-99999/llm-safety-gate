"""Ed25519 keypair for capability tokens.

Why asymmetric rather than HS256: with an HMAC secret, anything that can
*verify* a token can also *mint* one, so the PDP and the token authority
would have to share a secret. With Ed25519 the session broker / operator CLI
holds the private key and the PDP holds only the public key. If the PDP
process is compromised, it still cannot issue itself a grant.
"""

from __future__ import annotations

import datetime
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .isolation import IsolationError, fsync_dir, verify_private_key

PRIVATE_KEY_NAME = "session_broker_ed25519.pem"
PUBLIC_KEY_NAME = "session_broker_ed25519.pub"


def ensure_keypair(key_dir: Path) -> tuple[Path, Path]:
    """Create the keypair on first use. Private key is 0600, dir is 0700."""
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)
    priv_path = key_dir / PRIVATE_KEY_NAME
    pub_path = key_dir / PUBLIC_KEY_NAME

    if priv_path.exists() and pub_path.exists():
        return priv_path, pub_path

    private_key = ed25519.Ed25519PrivateKey.generate()
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Create private key with restrictive mode from the start, not after.
    # Both files are fsynced and the directory entry with them: a crash
    # between mint and sync must not leave a home whose keypair is half
    # there (or a public key whose private half never landed).
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv_bytes)
        fh.flush()
        os.fsync(fh.fileno())
    fd = os.open(pub_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pub_bytes)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(pub_path, 0o644)
    fsync_dir(priv_path)
    return priv_path, pub_path


def rotate_keypair(key_dir: Path) -> tuple[Path, Path, Path]:
    """Retire the current pair and generate a fresh one. Returns
    (backup_dir, new_priv_path, new_pub_path).

    The old files are MOVED (never parsed), so rotation works even when
    the old key is unloadable — a loose-permissioned key that `load`
    refuses is exactly when rotation is most needed. Backup keeps the
    original modes under a timestamped directory; the old bytes stay on
    their 0600 and the operator archives or destroys them per policy.
    Outstanding tokens die by key mismatch (nothing to revoke); the
    caller re-attests the audit checkpoint, which the old key signed.
    """
    key_dir = Path(key_dir)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = key_dir / f"rotated-{stamp}"
    backup.mkdir(parents=True, exist_ok=True)
    os.chmod(backup, 0o700)
    for name in (PRIVATE_KEY_NAME, PUBLIC_KEY_NAME):
        src = key_dir / name
        if src.exists():
            os.replace(src, backup / name)
    # The moves renamed entries in two directories; sync both, so a crash
    # cannot resurrect the old names or lose the backup half-moved.
    fsync_dir(backup / PRIVATE_KEY_NAME)
    fsync_dir(key_dir / PRIVATE_KEY_NAME)
    priv, pub = ensure_keypair(key_dir)
    return backup, priv, pub


def load_private_key(key_dir: Path):
    priv_path = Path(key_dir) / PRIVATE_KEY_NAME
    # Verified at every load, not just set at creation: a key loosened after
    # init (restored backup, stray chmod — any cause) must refuse, because
    # its bytes may already be copied. See `verify_private_key`.
    verify_private_key(priv_path)
    try:
        return serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    except OSError as exc:
        raise IsolationError(
            f"cannot read the signing key {priv_path}: {exc}"
        ) from exc


def load_public_key(key_dir: Path):
    pub_path = Path(key_dir) / PUBLIC_KEY_NAME
    return serialization.load_pem_public_key(pub_path.read_bytes())
