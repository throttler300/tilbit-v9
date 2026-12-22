"""Caller authentication for Tilbit v9 owner and grantee operations.

Account ids are public labels, so naming one proves nothing. This module adds
proof-of-possession secrets:

  * owner secret  - generated on the first ingest of a dataset and returned once
                    to the caller that created it. Only its SHA-256 hash is stored.
                    Required to append to, share, or revoke grants on that dataset.
  * grant read secret - generated when a grant is issued and returned once in the
                    share response (the owner hands it to the grantee out of band).
                    Only its SHA-256 hash is stored. Required, with the grant id,
                    to read through that grant.

Secrets are random 256-bit tokens. They are never written in plaintext and never
logged. Comparisons are constant time.

PostgreSQL path storage: a private directory (0700) holding one JSON file per
dataset / grant (0600). Default $TILBIT_AUTH_DIR, else ~/.tilbit-v9/auth.
The local file store keeps the same hashes inside its own store root.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from uuid import UUID


class CallerAuthError(PermissionError):
    """Fail-closed caller authentication error (message starts with a machine-readable code)."""


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def secret_matches(presented: object, stored_hash: object) -> bool:
    if not isinstance(presented, str) or not presented or not isinstance(stored_hash, str) or not stored_hash:
        return False
    return hmac.compare_digest(hash_secret(presented), stored_hash)


def default_auth_dir() -> Path:
    env = os.environ.get("TILBIT_AUTH_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".tilbit-v9" / "auth"


def default_key_dir() -> Path:
    env = os.environ.get("TILBIT_KEY_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".tilbit-v9" / "keys"


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def load_or_create_private_key(path: Path, length: int = 32) -> bytes:
    """Return a random key persisted at ``path`` (0600), creating it atomically if absent."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if not path.exists():
        tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(os.urandom(length))
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, path)  # fails if another process created it first
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    data = path.read_bytes()
    if len(data) != length:
        raise CallerAuthError(f"KEY_FILE_INVALID: {path.name} must be {length} bytes")
    return data


def _uuid_name(value: str) -> str:
    return str(UUID(str(value)))


def _db_dirname(db_key: str) -> str:
    safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in db_key)[:80]
    return f"{safe}-{hashlib.sha256(db_key.encode()).hexdigest()[:12]}"


class PgAuthStore:
    """Hashed owner and grant-read secrets for the PostgreSQL path."""

    def __init__(
        self, root: str | os.PathLike[str] | None = None, *, db_key: str | None = None
    ) -> None:
        base = Path(root).expanduser() if root is not None else default_auth_dir()
        # Secrets are bound to one database: recreating a database with the same dataset
        # ids must not inherit owner secrets registered for the old database.
        self.root = base / _db_dirname(db_key) if db_key else base
        for sub in ("owners", "grants"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
            os.chmod(self.root / sub, 0o700)
        os.chmod(self.root, 0o700)

    def _owner_path(self, dataset_id: str) -> Path:
        return self.root / "owners" / f"{_uuid_name(dataset_id)}.json"

    def _grant_path(self, grant_id: str) -> Path:
        return self.root / "grants" / f"{_uuid_name(grant_id)}.json"

    # owners
    def owner_registered(self, dataset_id: str) -> bool:
        try:
            return self._owner_path(dataset_id).exists()
        except ValueError:
            return False

    def register_owner(self, dataset_id: str) -> str | None:
        """Create the owner secret for a dataset if none exists. Returns it once, else None."""
        path = self._owner_path(dataset_id)
        secret = new_secret()
        doc = json.dumps({"dataset_id": _uuid_name(dataset_id), "owner_secret_sha256": hash_secret(secret)})
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return None
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(doc)
        return secret

    def verify_owner(self, dataset_id: str, owner_secret: object) -> bool:
        try:
            path = self._owner_path(dataset_id)
        except ValueError:
            return False
        if not path.exists():
            return False
        try:
            stored = json.loads(path.read_text(encoding="utf-8")).get("owner_secret_sha256")
        except (OSError, ValueError):
            return False
        return secret_matches(owner_secret, stored)

    # grants
    def register_grant(self, grant_id: str, dataset_id: str) -> str:
        secret = new_secret()
        _write_private(
            self._grant_path(grant_id),
            json.dumps({
                "grant_id": _uuid_name(grant_id),
                "dataset_id": _uuid_name(dataset_id),
                "grant_read_secret_sha256": hash_secret(secret),
            }).encode("utf-8"),
        )
        return secret

    def verify_grant_secret(self, grant_id: str, dataset_id: str, presented: object) -> bool:
        try:
            path = self._grant_path(grant_id)
            ds = _uuid_name(dataset_id)
        except ValueError:
            return False
        if not path.exists():
            return False
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if doc.get("dataset_id") != ds:
            return False
        return secret_matches(presented, doc.get("grant_read_secret_sha256"))
