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
import json
import os
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tilbit_v9.local_store import LocalFileStore, LocalStoreError, _read_json
from tilbit_v9.tier1.crypto import unwrap_dek_local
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


def export_portable_share(
    store: LocalFileStore,
    *,
    grant_id: str,
    grantee_public_key_b64: str,
    status_url: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a portable bundle and an active status document for an existing grant."""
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
    }
    return bundle, status


def _load_status(status_source: str) -> dict[str, Any]:
    try:
        if status_source.startswith("https://") or status_source.startswith("http://"):
            req = urllib.request.Request(status_source, headers={"User-Agent": "tilbit-v9-portable-share"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
        else:
            raw = Path(status_source).read_bytes()
        status = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError(f"STATUS_UNAVAILABLE: cannot read current grant status from {status_source}") from exc
    if not isinstance(status, dict) or status.get("format") != STATUS_FORMAT:
        raise LocalStoreError("STATUS_UNAVAILABLE: grant status document is not a portable-share status")
    return status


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
    source = status_source or bundle.get("status_url")
    if not source:
        raise LocalStoreError("STATUS_UNAVAILABLE: no grant status source")
    status = _load_status(source)
    if status.get("grant_id") != grant_id:
        raise LocalStoreError("STATUS_UNAVAILABLE: status document is for a different grant")
    if status.get("revoked") is True:
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked")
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
    op = sub.add_parser("open", help="Decrypt a portable share without the owner store")
    op.add_argument("--bundle", required=True)
    op.add_argument("--grantee-private", required=True, help="Base64 X25519 private key, or a keygen JSON file")
    op.add_argument("--status", default=None, help="Status file or URL. Defaults to the bundle status_url")
    op.add_argument("--grantee", default=None)
    rv = sub.add_parser("revoke-status", help="Mark a published status document revoked")
    rv.add_argument("--status", required=True)
    args = parser.parse_args(argv)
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
            )
            _write_json(Path(args.out), bundle)
            _write_json(Path(args.status_out), status)
            out = {
                "bundle": args.out,
                "status": args.status_out,
                "grant_id": bundle["grant_id"],
                "status_url": args.status_url,
                "backend": BACKEND,
            }
        elif args.cmd == "open":
            bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8")) if not args.bundle.startswith("http") else json.loads(
                urllib.request.urlopen(urllib.request.Request(args.bundle, headers={"User-Agent": "tilbit-v9-portable-share"}), timeout=30).read().decode("utf-8")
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
            status = json.loads(Path(args.status).read_text(encoding="utf-8"))
            updated = mark_status_revoked(status)
            _write_json(Path(args.status), updated)
            out = updated
        else:
            raise LocalStoreError(f"unknown command {args.cmd}")
    except (LocalStoreError, ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
