"""Portable share: a platform on another machine can receive an encrypted Tilbit grant.

The local file store keeps the per-grant KEK in the owner's store, so a grantee on
another machine could not decrypt. This module exports a self-contained bundle:

  * ciphertext records (Tier 1 AES-256-GCM row envelopes, unchanged),
  * the grant document, including each DEK wrapped under the per-grant KEK,
  * that per-grant KEK wrapped to the grantee's X25519 public key
    (ephemeral X25519 + HKDF-SHA256 + AES-256-GCM).

The owner's master key and the raw grant KEK are not placed in the bundle.
A grantee who holds the matching private key decrypts the bundle on another
machine without opening the owner's store and without PostgreSQL.

Revocation: the owner publishes a status document. Opening a bundle fetches the
current status and fails closed with GRANT_REVOKED when the grant is revoked, and
fails closed if the status cannot be read. A grantee who already decrypted and
copied the plaintext, or who cached the unwrapped key, is outside this check.
That is the same limit the local store already states.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tilbit_v9.local_store import LocalFileStore, LocalStoreError, _read_json
from tilbit_v9.tier1.crypto import jcs_dumps, unwrap_dek_local
from tilbit_v9.tier2.contribution_protocol import canonical_account_id

BUNDLE_FORMAT = "tilbit-v9-portable-share-v1"
STATUS_FORMAT = "tilbit-v9-portable-share-status-v1"
BACKEND = "portable_share"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _raw_public(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _raw_private(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


SPLIT_FORMAT = "tilbit-v9-witness-split-kek-v1"


def generate_grantee_keypair() -> dict[str, str]:
    private = X25519PrivateKey.generate()
    return {
        "algorithm": "X25519",
        "private_key_b64": _b64e(_raw_private(private)),
        "public_key_b64": _b64e(_raw_public(private.public_key())),
    }


def _wrap_key(grant_kek: bytes, grantee_public_raw: bytes, grant_id: str) -> dict[str, str]:
    if len(grantee_public_raw) != 32:
        raise LocalStoreError("GRANTEE_KEY_INVALID: grantee public key must be 32 bytes")
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(grantee_public_raw))
    eph_pub = _raw_public(ephemeral.public_key())
    wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"tilbit-v9-portable-share-v1|" + grant_id.encode("ascii"),
    ).derive(shared)
    nonce = os.urandom(12)
    aad = grant_id.encode("ascii") + grantee_public_raw + eph_pub
    ciphertext = AESGCM(wrap_key).encrypt(nonce, grant_kek, aad)
    return {
        "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
        "ephemeral_public_key_b64": _b64e(eph_pub),
        "nonce_b64": _b64e(nonce),
        "wrapped_grant_kek_b64": _b64e(ciphertext),
    }


def _unwrap_key(wrapped: dict[str, str], grantee_private_raw: bytes, grantee_public_raw: bytes, grant_id: str) -> bytes:
    private = X25519PrivateKey.from_private_bytes(grantee_private_raw)
    eph_pub = _b64d(wrapped["ephemeral_public_key_b64"])
    shared = private.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"tilbit-v9-portable-share-v1|" + grant_id.encode("ascii"),
    ).derive(shared)
    aad = grant_id.encode("ascii") + grantee_public_raw + eph_pub
    try:
        return AESGCM(wrap_key).decrypt(_b64d(wrapped["nonce_b64"]), _b64d(wrapped["wrapped_grant_kek_b64"]), aad)
    except (InvalidTag, KeyError, ValueError) as exc:
        raise LocalStoreError("GRANT_KEY_INVALID: this private key cannot open the portable share") from exc


# ---------------------------------------------------------------------- signed status
_STATUS_SIG_CONTEXT = b"tilbit-v9-portable-share-status-v1|"


def _status_signing_key(store: LocalFileStore) -> Ed25519PrivateKey:
    """Owner Ed25519 status-signing key, kept 0600 in the owner store root."""
    path = store.root / "status_signing.ed25519"
    if not path.exists():
        from tilbit_v9.local_store import _write_private

        seed = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(seed)
        except FileExistsError:
            pass
    raw = path.read_bytes()
    if len(raw) != 32:
        raise LocalStoreError("STATUS_SIGNING_KEY_INVALID: status_signing.ed25519 must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _status_public_b64(key: Ed25519PrivateKey) -> str:
    return _b64e(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def sign_status(store: LocalFileStore, status: dict[str, Any]) -> dict[str, Any]:
    """Return the status document signed by the owner status key."""
    key = _status_signing_key(store)
    body = {k: v for k, v in status.items() if k != "signature_b64"}
    body["status_signing_public_key_b64"] = _status_public_b64(key)
    sig = key.sign(_STATUS_SIG_CONTEXT + jcs_dumps(body))
    body["signature_b64"] = _b64e(sig)
    return body


def _verify_status_signature(status: dict[str, Any], pinned_public_b64: object) -> None:
    if not isinstance(pinned_public_b64, str) or not pinned_public_b64:
        raise LocalStoreError(
            "STATUS_UNTRUSTED: bundle carries no owner status verification key (unsigned legacy bundle)"
        )
    sig_b64 = status.get("signature_b64")
    if not isinstance(sig_b64, str):
        raise LocalStoreError("STATUS_UNTRUSTED: status document is not signed")
    if status.get("status_signing_public_key_b64") != pinned_public_b64:
        raise LocalStoreError("STATUS_UNTRUSTED: status signed by a different key than the bundle pins")
    body = {k: v for k, v in status.items() if k != "signature_b64"}
    try:
        pub = Ed25519PublicKey.from_public_bytes(_b64d(pinned_public_b64))
        pub.verify(_b64d(sig_b64), _STATUS_SIG_CONTEXT + jcs_dumps(body))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("STATUS_UNTRUSTED: status signature is invalid") from exc


# ---------------------------------------------------------------------- owner revocation anchor
# A published status location can be rewritten by whoever controls it, so an older
# owner-signed "active" status can be replayed. The reader therefore also needs the
# owner's own revocation record, kept in the owner store, which rewriting the published
# status cannot change. If that record cannot be read and verified, the open fails closed.
ANCHOR_FORMAT = "tilbit-v9-portable-revocation-anchor-v1"
_ANCHOR_SIG_CONTEXT = b"tilbit-v9-portable-revocation-anchor-v1|"
_ANCHOR_NAME = "portable_revocation_anchor.json"


def _anchor_path(store: LocalFileStore, grant_id: str) -> Path:
    return store._grant_dir(grant_id) / _ANCHOR_NAME


def _sign_anchor(store: LocalFileStore, body: dict[str, Any]) -> dict[str, Any]:
    key = _status_signing_key(store)
    doc = {k: v for k, v in body.items() if k != "signature_b64"}
    doc["status_signing_public_key_b64"] = _status_public_b64(key)
    doc["signature_b64"] = _b64e(key.sign(_ANCHOR_SIG_CONTEXT + jcs_dumps(doc)))
    return doc


def _write_anchor(store: LocalFileStore, grant_id: str, revoked: bool) -> None:
    from tilbit_v9.local_store import _write_private

    path = _anchor_path(store, grant_id)
    previous_revoked_at = None
    if path.exists():
        try:
            previous_revoked_at = json.loads(path.read_text(encoding="utf-8")).get("revoked_at_us")
        except (OSError, ValueError):
            previous_revoked_at = None
    now = int(time.time() * 1_000_000)
    doc = _sign_anchor(
        store,
        {
            "format": ANCHOR_FORMAT,
            "grant_id": str(grant_id),
            "revoked": bool(revoked),
            "revoked_at_us": (previous_revoked_at or now) if revoked else None,
            "updated_at_us": now,
        },
    )
    _write_private(path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())


def _anchor_owner_revocation(store: LocalFileStore, grant_id: str) -> None:
    """Record an owner revocation in the owner store anchor (never undone here)."""
    try:
        store._grant_dir(grant_id)
    except ValueError:
        return
    _write_anchor(store, grant_id, True)


def _check_owner_anchor(bundle: dict[str, Any], status: dict[str, Any], grant_id: str) -> None:
    """Fail closed unless the owner's store record proves this grant is not revoked."""
    anchor_ref = status.get("revocation_anchor_path")
    if not isinstance(anchor_ref, str) or not anchor_ref or anchor_ref != bundle.get("revocation_anchor_path"):
        raise LocalStoreError(
            "STATUS_FRESHNESS_UNPROVEN: no owner revocation record is bound to this share; failing closed"
        )
    path = Path(anchor_ref)
    try:
        anchor = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError(
            "STATUS_FRESHNESS_UNPROVEN: owner revocation record cannot be read "
            "(portable shares can be opened only where the owner's revocation record is reachable); failing closed"
        ) from exc
    if not isinstance(anchor, dict) or anchor.get("format") != ANCHOR_FORMAT or anchor.get("grant_id") != grant_id:
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner revocation record is not for this grant; failing closed")
    pinned = bundle.get("status_signing_public_key_b64")
    sig_b64 = anchor.get("signature_b64")
    if not isinstance(pinned, str) or not pinned or not isinstance(sig_b64, str):
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner revocation record is not signed; failing closed")
    if anchor.get("status_signing_public_key_b64") != pinned:
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner revocation record signed by a different key; failing closed")
    body = {k: v for k, v in anchor.items() if k != "signature_b64"}
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(pinned)).verify(_b64d(sig_b64), _ANCHOR_SIG_CONTEXT + jcs_dumps(body))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner revocation record signature is invalid; failing closed") from exc
    revoked = anchor.get("revoked", None)
    if revoked is True:
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked by the owner")
    if revoked is not False:
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner revocation record 'revoked' must be boolean; failing closed")
    # Defense in depth: the grant record in the same owner store must also be unrevoked.
    gpath = path.parent / "grant.json"
    if path.name != _ANCHOR_NAME or path.parent.name != str(grant_id):
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner revocation record path is unexpected; failing closed")
    try:
        grant_doc = json.loads(gpath.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner grant record cannot be read; failing closed") from exc
    if not isinstance(grant_doc, dict) or "revoked_at_us" not in grant_doc:
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: owner grant record is unreadable; failing closed")
    if grant_doc.get("revoked_at_us") is not None:
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked by the owner")


# ---------------------------------------------------------------------- published revocation record
# Remote readers cannot read the owner store, so the owner also publishes a signed
# revocation record next to the status (<status location> + ".revocation"). Opening needs
# it to be present, owner-signed and revoked=false. Restoring an old "active" status does
# not restore this record. Limit: whoever can rewrite the published location can also
# restore an old copy of this record; only the owner-store check (when reachable) stops that.
PUBLISHED_REVOCATION_FORMAT = "tilbit-v9-portable-published-revocation-v1"
_PUB_SIG_CONTEXT = b"tilbit-v9-portable-published-revocation-v1|"
PUBLISHED_REVOCATION_SUFFIX = ".revocation"


def published_revocation_location(status_location: str) -> str:
    return str(status_location) + PUBLISHED_REVOCATION_SUFFIX


def _sign_published_revocation(store: LocalFileStore, grant_id: str, revoked: bool, revoked_at_us: int | None) -> dict[str, Any]:
    key = _status_signing_key(store)
    doc = {
        "format": PUBLISHED_REVOCATION_FORMAT,
        "grant_id": str(grant_id),
        "revoked": bool(revoked),
        "revoked_at_us": revoked_at_us,
        "status_signing_public_key_b64": _status_public_b64(key),
    }
    doc["signature_b64"] = _b64e(key.sign(_PUB_SIG_CONTEXT + jcs_dumps(doc)))
    return doc


def _published_revocation_index(store: LocalFileStore, grant_id: str) -> Path:
    return store._grant_dir(grant_id) / "portable_published_revocation_paths.json"


def _remember_published_revocation_path(store: LocalFileStore, grant_id: str, path: Path) -> None:
    from tilbit_v9.local_store import _write_private

    idx = _published_revocation_index(store, grant_id)
    paths = []
    if idx.exists():
        try:
            paths = json.loads(idx.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            paths = []
    rp = str(Path(path).resolve())
    if rp not in paths:
        paths.append(rp)
    _write_private(idx, json.dumps(paths, indent=2).encode())


def write_published_revocation(store: LocalFileStore, grant_id: str, path: Path, revoked: bool = False) -> dict[str, Any]:
    """Write the owner-signed published revocation record; once revoked it stays revoked."""
    path = Path(path)
    prev_at = None
    if path.exists():
        try:
            prev = json.loads(path.read_text(encoding="utf-8"))
            if prev.get("grant_id") == str(grant_id) and prev.get("revoked") is True:
                revoked = True
                prev_at = prev.get("revoked_at_us")
        except (OSError, ValueError):
            pass
    if revoked and prev_at is None:
        prev_at = int(time.time() * 1_000_000)
    doc = _sign_published_revocation(store, grant_id, revoked, prev_at if revoked else None)
    _write_json(path, doc)
    _remember_published_revocation_path(store, grant_id, path)
    return doc


def _revoke_published_revocations(store: LocalFileStore, grant_id: str) -> int:
    try:
        idx = _published_revocation_index(store, grant_id)
    except ValueError:
        return 0
    if not idx.exists():
        return 0
    try:
        paths = json.loads(idx.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    n = 0
    for item in paths if isinstance(paths, list) else []:
        try:
            write_published_revocation(store, grant_id, Path(item), revoked=True)
            n += 1
        except Exception:  # noqa: BLE001
            continue
    return n


def _load_published_revocation(location: str) -> dict[str, Any]:
    if location.startswith("http://"):
        raise LocalStoreError("STATUS_URL_INSECURE: plain http:// revocation record refused")
    try:
        if location.startswith("https://"):
            req = urllib.request.Request(location, headers={"User-Agent": "tilbit-v9-portable-share"})
            opener = urllib.request.build_opener(_HttpsOnlyRedirect)
            with opener.open(req, timeout=30) as resp:
                raw = resp.read()
        else:
            raw = Path(location).read_bytes()
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError(
            "REVOCATION_RECORD_UNAVAILABLE: cannot read the published revocation record beside the status; failing closed"
        ) from exc
    if not isinstance(doc, dict):
        raise LocalStoreError("REVOCATION_RECORD_UNAVAILABLE: published revocation record is malformed; failing closed")
    return doc


def _check_published_revocation(bundle: dict[str, Any], source: str, grant_id: str) -> None:
    doc = _load_published_revocation(published_revocation_location(source))
    if doc.get("format") != PUBLISHED_REVOCATION_FORMAT or doc.get("grant_id") != grant_id:
        raise LocalStoreError("REVOCATION_RECORD_UNTRUSTED: published revocation record is not for this grant; failing closed")
    pinned = bundle.get("status_signing_public_key_b64")
    sig = doc.get("signature_b64")
    if not isinstance(pinned, str) or not pinned or not isinstance(sig, str) or doc.get("status_signing_public_key_b64") != pinned:
        raise LocalStoreError("REVOCATION_RECORD_UNTRUSTED: published revocation record is not signed by the owner key; failing closed")
    body = {k: v for k, v in doc.items() if k != "signature_b64"}
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(pinned)).verify(_b64d(sig), _PUB_SIG_CONTEXT + jcs_dumps(body))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("REVOCATION_RECORD_UNTRUSTED: published revocation record signature is invalid; failing closed") from exc
    if doc.get("revoked") is True:
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked")
    if doc.get("revoked") is not False:
        raise LocalStoreError("REVOCATION_RECORD_UNTRUSTED: published revocation record 'revoked' must be boolean; failing closed")


def _owner_store_reachable(bundle: dict[str, Any], status: dict[str, Any], grant_id: str) -> bool:
    anchor_ref = status.get("revocation_anchor_path")
    if not isinstance(anchor_ref, str) or not anchor_ref or anchor_ref != bundle.get("revocation_anchor_path"):
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: no owner revocation record is bound to this share; failing closed")
    gdir = Path(anchor_ref).parent
    return gdir.is_dir() and (gdir / "grant.json").exists()


def _check_owner_store_if_reachable(bundle: dict[str, Any], status: dict[str, Any], grant_id: str) -> None:
    """If the owner's grant directory is reachable, its records are authoritative."""
    anchor_ref = status.get("revocation_anchor_path")
    if not isinstance(anchor_ref, str) or not anchor_ref or anchor_ref != bundle.get("revocation_anchor_path"):
        raise LocalStoreError("STATUS_FRESHNESS_UNPROVEN: no owner revocation record is bound to this share; failing closed")
    gdir = Path(anchor_ref).parent
    if not gdir.is_dir():
        return  # owner store not reachable from this reader; the published revocation record decides
    _check_owner_anchor(bundle, status, grant_id)


def _link_status_path(store: LocalFileStore, grant_id: str, status_path: Path) -> None:
    gdir = store._grant_dir(grant_id)
    link = gdir / "portable_status_paths.json"
    paths = []
    if link.exists():
        try:
            paths = json.loads(link.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            paths = []
    rp = str(status_path.resolve())
    if rp not in paths:
        paths.append(rp)
    from tilbit_v9.local_store import _write_private

    _write_private(link, json.dumps(paths, indent=2).encode())


def revoke_status_file(store: LocalFileStore, status_path: Path) -> dict[str, Any]:
    status = json.loads(Path(status_path).read_text(encoding="utf-8"))
    if status.get("grant_id"):
        _anchor_owner_revocation(store, str(status["grant_id"]))
        from tilbit_v9 import revocation_service as rs

        rs.revoke_channels(store, str(status["grant_id"]))
        write_published_revocation(
            store, str(status["grant_id"]), Path(published_revocation_location(str(status_path))), revoked=True
        )
    updated = sign_status(store, mark_status_revoked(status))
    _write_json(Path(status_path), updated)
    return updated


def export_portable_share(
    store: LocalFileStore,
    *,
    grant_id: str,
    grantee_public_key_b64: str,
    status_url: str,
    owner_secret: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a portable bundle and a signed active status document for an existing grant.

    Requires the dataset ``owner_secret``. The bundle pins the owner's status verification
    key; opening accepts only a status signed by that key.
    """
    if status_url.startswith("http://"):
        raise LocalStoreError("STATUS_URL_INSECURE: status_url must use https:// or be a local file")
    try:
        gdir = store._grant_dir(grant_id)
    except ValueError as exc:
        raise LocalStoreError(f"GRANT_NOT_FOUND: {grant_id!r}") from exc
    gpath = gdir / "grant.json"
    if not gpath.exists():
        raise LocalStoreError(f"GRANT_NOT_FOUND: {grant_id}")
    grant = _read_json(gpath)
    kek_path = gdir / "grant.kek"
    if grant.get("revoked_at_us") is not None or not kek_path.exists():
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked")
    if grant.get("expires_at_us") is not None and int(time.time() * 1_000_000) > int(grant["expires_at_us"]):
        raise LocalStoreError(f"GRANT_EXPIRED: grant {grant_id} expired")
    store._require_owner_secret(grant["dataset_id"], owner_secret)
    grant_kek = kek_path.read_bytes()
    try:
        grantee_public_raw = _b64d(grantee_public_key_b64)
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("GRANTEE_KEY_INVALID: grantee public key is not valid base64") from exc
    records = []
    for rid in grant["record_ids"]:
        rec = store._load_record(rid)
        public_rec = {k: v for k, v in rec.items() if k != "owner_dek_envelope"}
        records.append(public_rec)
    bundle = {
        "format": BUNDLE_FORMAT,
        "backend": BACKEND,
        "grant_id": grant["grant_id"],
        "dataset_id": grant["dataset_id"],
        "grantee_account_id": grant["grantee_account_id"],
        "expires_at_us": grant.get("expires_at_us"),
        "status_url": status_url,
        "status_signing_public_key_b64": _status_public_b64(_status_signing_key(store)),
        "grantee_public_key_b64": grantee_public_key_b64,
        "grant_kek_wrapped_to_grantee": _wrap_key(grant_kek, grantee_public_raw, grant["grant_id"]),
        "grant": {
            "grant_id": grant["grant_id"],
            "dataset_id": grant["dataset_id"],
            "grantee_account_id": grant["grantee_account_id"],
            "record_ids": grant["record_ids"],
            "expires_at_us": grant.get("expires_at_us"),
            "grant_dek_envelopes": grant["grant_dek_envelopes"],
        },
        "records": records,
        "owner_store_required_to_decrypt": False,
        "postgresql_required": False,
    }
    status = {
        "format": STATUS_FORMAT,
        "grant_id": grant["grant_id"],
        "revoked": False,
        "revoked_at_us": None,
        "status_url": status_url,
        "issued_at_us": int(time.time() * 1_000_000),
    }
    from tilbit_v9 import revocation_service as rs

    # Split key: the bundle carries the grant KEK XOR a random 32-byte mask. The mask is kept only by the
    # revocation witness, which releases it only in a fresh signed "active" answer and deletes it on revoke.
    # The bundle plus the grantee private key alone no longer decrypts.
    key_mask = os.urandom(32)
    masked_kek = bytes(a ^ b for a, b in zip(grant_kek, key_mask))
    bundle["grant_kek_wrapped_to_grantee"] = _wrap_key(masked_kek, grantee_public_raw, grant["grant_id"])
    bundle["grant_kek_split"] = SPLIT_FORMAT
    live = rs.register_export(store, grant["grant_id"], key_mask, hashlib.sha256(masked_kek).hexdigest())
    bundle.update(live)
    status.update(live)
    anchor = str(_anchor_path(store, grant["grant_id"]).resolve())
    if not _anchor_path(store, grant["grant_id"]).exists():
        _write_anchor(store, grant["grant_id"], False)
    status["revocation_anchor_path"] = anchor
    bundle["revocation_anchor_path"] = anchor
    if not status_url.startswith("https://"):
        _link_status_path(store, grant["grant_id"], Path(status_url))
        write_published_revocation(store, grant["grant_id"], Path(published_revocation_location(status_url)), revoked=False)
        rs.register_lease(live["live_revocation_service_id"], live["live_revocation_channel"], grant["grant_id"], status_url)
    return bundle, sign_status(store, status)


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if not str(newurl).lower().startswith("https://"):
            raise LocalStoreError("STATUS_URL_INSECURE: redirect to a non-https status URL refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _load_status(status_source: str) -> dict[str, Any]:
    if status_source.startswith("http://"):
        raise LocalStoreError("STATUS_URL_INSECURE: plain http:// status is refused; use https://")
    try:
        if status_source.startswith("https://"):
            req = urllib.request.Request(status_source, headers={"User-Agent": "tilbit-v9-portable-share"})
            opener = urllib.request.build_opener(_HttpsOnlyRedirect)
            with opener.open(req, timeout=30) as resp:
                if not str(resp.geturl()).lower().startswith("https://"):
                    raise LocalStoreError("STATUS_URL_INSECURE: status fetched over a non-https URL")
                raw = resp.read()
        else:
            raw = Path(status_source).read_bytes()
        status = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError(f"STATUS_UNAVAILABLE: cannot read current grant status from {status_source}") from exc
    if not isinstance(status, dict) or status.get("format") != STATUS_FORMAT:
        raise LocalStoreError("STATUS_UNAVAILABLE: grant status document is not a portable-share status")
    return status


def _witness_decrypt(bundle, live_answer, grant_id, private_raw, public_raw):
    import secrets as _secrets
    import urllib.error
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
    from tilbit_v9 import revocation_witness as rw

    masked = _unwrap_key(bundle["grant_kek_wrapped_to_grantee"], private_raw, public_raw, grant_id)
    base = (live_answer or {}).get("_witness_open_base") or rw.DEFAULT_WITNESS_URL
    rpriv = X25519PrivateKey.generate()
    rpub = _raw_public(rpriv.public_key())
    nonce = _secrets.token_hex(16)
    sid = bundle["live_revocation_service_id"]; chan = bundle["live_revocation_channel"]
    req = {"service_id": sid, "channel_id": chan, "grant_id": grant_id, "nonce": nonce,
           "masked_kek_b64": _b64e(masked), "reader_public_key_b64": _b64e(rpub),
           "grantee_public_key_b64": _b64e(public_raw), "bundle": bundle}
    try:
        ans = rw.witness_open(base, req)
    except urllib.error.HTTPError as exc:
        try:
            err = json.loads(exc.read().decode()).get("error", "")
        except Exception:  # noqa: BLE001
            err = ""
        if exc.code == 403 and str(err).startswith("GRANT_REVOKED"):
            raise LocalStoreError(str(err)) from exc
        raise LocalStoreError(f"WITNESS_OPEN_REFUSED: {err or exc.code}; failing closed") from exc
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("LIVE_STATUS_UNAVAILABLE: cannot reach the revocation witness to decrypt; failing closed") from exc
    if not isinstance(ans, dict) or ans.get("format") != "tilbit-v9-witness-open-v1":
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: witness decrypt answer has the wrong format")
    pinned = bundle.get("status_signing_public_key_b64")
    body = {k: v for k, v in ans.items() if k != "signature_b64"}
    try:
        if ans.get("status_signing_public_key_b64") != pinned:
            raise ValueError("key")
        Ed25519PublicKey.from_public_bytes(_b64d(pinned)).verify(
            _b64d(ans["signature_b64"]), b"tilbit-v9-witness-open-v1|" + jcs_dumps(body))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: witness decrypt answer signature is invalid") from exc
    if ans.get("nonce") != nonce or ans.get("grant_id") != grant_id or ans.get("channel_id") != chan \
            or ans.get("service_id") != sid or ans.get("reader_public_key_b64") != _b64e(rpub):
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: witness decrypt answer is not for this request")
    aad = b"tilbit-v9-witness-open-v1|" + f"{sid}|{chan}|{grant_id}|{nonce}".encode("ascii")
    shared = rpriv.exchange(X25519PublicKey.from_public_bytes(_b64d(ans["ephemeral_public_key_b64"])))
    k = _HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad).derive(shared)
    try:
        plain = _AESGCM(k).decrypt(_b64d(ans["nonce_b64"]), _b64d(ans["ciphertext_b64"]), aad)
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("WITNESS_OPEN_REFUSED: witness decrypt answer cannot be decrypted") from exc
    return json.loads(plain.decode("utf-8"))


def open_portable_share(
    bundle: dict[str, Any],
    *,
    grantee_private_key_b64: str,
    status_source: str | None = None,
    grantee_account_id: str | None = None,
) -> dict[str, Any]:
    """Decrypt a portable bundle on a machine that does not have the owner's store."""
    if bundle.get("format") != BUNDLE_FORMAT:
        raise LocalStoreError("BUNDLE_INVALID: not a tilbit-v9 portable share")
    grant_id = bundle["grant_id"]
    source = bundle.get("status_url")
    if not source:
        raise LocalStoreError("STATUS_UNAVAILABLE: bundle has no grant status_url")
    if status_source is not None and str(status_source) != str(source):
        # A caller-chosen status copy could be stale or forged: only the status location
        # fixed in the bundle at export is trusted.
        raise LocalStoreError(
            "STATUS_SOURCE_MISMATCH: status is read only from the bundle status_url; "
            "a different --status / status_source is refused"
        )
    status = _load_status(source)
    if status.get("grant_id") != grant_id:
        raise LocalStoreError("STATUS_UNAVAILABLE: status document is for a different grant")
    _verify_status_signature(status, bundle.get("status_signing_public_key_b64"))
    # The bundle is not signed, so a holder could repoint its status_url at an old copy.
    # The owner-signed status names the location it was issued for; it must be this one.
    if status.get("status_url") != source:
        raise LocalStoreError(
            "STATUS_SOURCE_MISMATCH: signed status was issued for a different status location; "
            "the bundle status_url may have been changed"
        )
    revoked = status.get("revoked", None)
    if revoked is True:
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked")
    if revoked is not False:
        raise LocalStoreError(
            "STATUS_UNAVAILABLE: status 'revoked' must be boolean false to open; failing closed"
        )
    # Freshness: the published status may have been rolled back to an older signed
    # "active" copy, so also require the owner's revocation record in the owner store.
    store_reachable = _owner_store_reachable(bundle, status, grant_id)
    try:
        _check_published_revocation(bundle, source, grant_id)
    except LocalStoreError as exc:
        # A missing published record can be excused only by the owner's own store saying active.
        if not (store_reachable and str(exc).startswith("REVOCATION_RECORD_UNAVAILABLE")):
            raise
    if store_reachable:
        _check_owner_anchor(bundle, status, grant_id)
    # Current revocation from the owner-run revocation service, which is outside the
    # published location. Restoring every published file cannot change its answer.
    from tilbit_v9 import revocation_service as rs

    live_answer = rs.check_live_revocation(bundle, status, grant_id)
    grant = bundle["grant"]
    if grant.get("expires_at_us") is not None and int(time.time() * 1_000_000) > int(grant["expires_at_us"]):
        raise LocalStoreError(f"GRANT_EXPIRED: grant {grant_id} expired")
    if grantee_account_id is not None and canonical_account_id(grantee_account_id) != grant["grantee_account_id"]:
        raise LocalStoreError("GRANTEE_MISMATCH: grant was issued to another account")
    try:
        private_raw = _b64d(grantee_private_key_b64)
        public_raw = _b64d(bundle["grantee_public_key_b64"])
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("GRANT_KEY_INVALID: key is not valid base64") from exc
    if len(private_raw) != 32:
        raise LocalStoreError("GRANT_KEY_INVALID: grantee private key must be 32 bytes")
    derived_public = _raw_public(X25519PrivateKey.from_private_bytes(private_raw).public_key())
    if derived_public != public_raw:
        raise LocalStoreError("GRANT_KEY_INVALID: this private key cannot open the portable share")
    if bundle.get("grant_kek_split") == SPLIT_FORMAT:
        # Split key: the witness decrypts and returns the records encrypted to a fresh key of this reader.
        # The key mask never leaves the witness. Proof of the grantee private key: only it can unwrap the
        # masked grant KEK that the witness checks against the hash stored at export.
        records = _witness_decrypt(bundle, live_answer, grant_id, private_raw, public_raw)
        return {
            "grant_id": grant_id,
            "dataset_id": grant["dataset_id"],
            "records": records,
            "backend": BACKEND,
            "owner_store_used": False,
            "postgresql_used": False,
            "status_checked": source,
            "decrypted_by": "revocation witness",
        }
    grant_kek = _unwrap_key(bundle["grant_kek_wrapped_to_grantee"], private_raw, public_raw, grant_id)
    by_id = {rec["record_id"]: rec for rec in bundle["records"]}
    helper = LocalFileStore.__new__(LocalFileStore)
    records = []
    for rid in grant["record_ids"]:
        rec = by_id.get(rid)
        if rec is None:
            raise LocalStoreError(f"BUNDLE_INVALID: missing ciphertext for record {rid}")
        try:
            dek = unwrap_dek_local(
                kek=grant_kek,
                envelope=grant["grant_dek_envelopes"][rid],
                expected_dataset_id=rec["dataset_id"],
                expected_dek_id=rec["dek_id"],
                expected_purpose="parquet_file",
                expected_write_fence_gen=0,
                expected_file_id=rec["file_id"],
            )
        except Exception as exc:  # noqa: BLE001
            raise LocalStoreError("GRANT_KEY_INVALID: capability cannot unwrap this grant") from exc
        records.append(helper._decrypt_record(rec, dek))
    return {
        "grant_id": grant_id,
        "dataset_id": grant["dataset_id"],
        "records": records,
        "backend": BACKEND,
        "owner_store_used": False,
        "postgresql_used": False,
        "status_checked": source,
    }


def mark_status_revoked(status: dict[str, Any]) -> dict[str, Any]:
    updated = dict(status)
    updated["revoked"] = True
    if updated.get("revoked_at_us") is None:
        updated["revoked_at_us"] = int(time.time() * 1_000_000)
    return updated


def _write_json(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tilbit_v9.portable_share",
        description="Export an encrypted grant so another machine can receive it, and open that bundle.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="Create a grantee X25519 keypair")
    ex = sub.add_parser("export", help="Export a portable share bundle from an owner store")
    ex.add_argument("--store", required=True)
    ex.add_argument("--grant", required=True)
    ex.add_argument("--grantee-public", required=True, help="Base64 X25519 public key")
    ex.add_argument("--status-url", required=True)
    ex.add_argument("--out", required=True)
    ex.add_argument("--status-out", required=True)
    ex.add_argument("--owner-secret", default=None, help="Dataset owner secret from the first write")
    op = sub.add_parser("open", help="Decrypt a portable share without the owner store")
    op.add_argument("--bundle", required=True)
    op.add_argument("--grantee-private", required=True, help="Base64 X25519 private key, or a keygen JSON file")
    op.add_argument("--status", default=None, help="Optional. Must equal the bundle status_url; any other source is refused")
    op.add_argument("--grantee", default=None)
    rv = sub.add_parser("revoke-status", help="Mark a published status document revoked")
    rv.add_argument("--status", required=True)
    rv.add_argument("--store", required=True, help="Owner store holding the status signing key")
    raw = list(sys.argv[1:] if argv is None else argv)
    # A generated owner secret can begin with "-"; argparse would read it as an option.
    fixed: list[str] = []
    i = 0
    while i < len(raw):
        if raw[i] == "--owner-secret" and i + 1 < len(raw):
            fixed.append(raw[i] + "=" + raw[i + 1])
            i += 2
            continue
        fixed.append(raw[i])
        i += 1
    args = parser.parse_args(fixed)
    try:
        if args.cmd == "keygen":
            out: Any = generate_grantee_keypair()
        elif args.cmd == "export":
            store = LocalFileStore(args.store)
            bundle, status = export_portable_share(
                store,
                grant_id=args.grant,
                grantee_public_key_b64=args.grantee_public,
                status_url=args.status_url,
                owner_secret=args.owner_secret,
            )
            _link_status_path(store, bundle["grant_id"], Path(args.status_out))
            _write_json(Path(args.out), bundle)
            _write_json(Path(args.status_out), status)
            rs_register = __import__("tilbit_v9.revocation_service", fromlist=["register_lease"])
            rs_register.register_lease(
                bundle["live_revocation_service_id"], bundle["live_revocation_channel"], bundle["grant_id"], args.status_out
            )
            write_published_revocation(
                store, bundle["grant_id"], Path(published_revocation_location(args.status_out)), revoked=False
            )
            out = {
                "bundle": args.out,
                "status": args.status_out,
                "grant_id": bundle["grant_id"],
                "status_url": args.status_url,
                "backend": BACKEND,
            }
        elif args.cmd == "open":
            if args.bundle.startswith("http://"):
                raise LocalStoreError("BUNDLE_URL_INSECURE: plain http:// bundle URL refused; use https://")
            bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8")) if not args.bundle.startswith("http") else json.loads(
                urllib.request.build_opener(_HttpsOnlyRedirect).open(urllib.request.Request(args.bundle, headers={"User-Agent": "tilbit-v9-portable-share"}), timeout=30).read().decode("utf-8")
            )
            key_arg = args.grantee_private
            if Path(key_arg).exists():
                key_doc = json.loads(Path(key_arg).read_text(encoding="utf-8"))
                key_arg = key_doc["private_key_b64"] if isinstance(key_doc, dict) else key_arg
            out = open_portable_share(
                bundle,
                grantee_private_key_b64=key_arg,
                status_source=args.status,
                grantee_account_id=args.grantee,
            )
        elif args.cmd == "revoke-status":
            out = revoke_status_file(LocalFileStore(args.store), Path(args.status))
        else:
            raise LocalStoreError(f"unknown command {args.cmd}")
    except (LocalStoreError, ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
