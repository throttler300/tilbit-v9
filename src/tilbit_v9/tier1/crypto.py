"""Tier 1 Irreversible Kernel: Canonical RFC 8949 CBOR, RFC 8785 JCS, Salted Commitments,
Collision-Free TILBIT9A Row AAD, AES-256-GCM Envelope Encryption, TB9S Streaming, and KMS Preimages.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import struct
from typing import Any
from uuid import UUID

import cbor2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Normative Constants (§1.3, §2.3, §2.4)
# ---------------------------------------------------------------------------

MAX_SAFE_JSON_INT = (1 << 53) - 1
MIN_SAFE_JSON_INT = -MAX_SAFE_JSON_INT
MAX_PROPS_BYTES = 65_536
MAX_ANNOTATION_BYTES = 65_536
TB9S_CHUNK_BYTES = 4_194_304  # 4 MiB
TB9S_HEADER_BYTES = 48
TB9S_CHUNK_OVERHEAD = 21  # 4B pt_len + 1B is_final + 16B GCM tag

DOMAIN_TAGS = frozenset({
    "TBM9", "TB9S", "TB9S-NONCE", "TILBIT9P", "TILBIT9G", "TILBIT9R",
    "TILBIT9L", "TILBIT9E", "TILBIT9A", "TILBIT9N", "TB9-SIG-PROD",
    "TB9-SIG-RECEIPT", "TB9-SIG-ROOT", "TB9-SIG-WORM", "TB9-SIG-CATALOG",
    "TB9-ANN", "TB9-RCPT", "TB9-XFORM-V1", "TB9-CURSOR-V1",
    "TB9-PURGE-AUTH-V1", "TB9-DR-MAINT-V1",
})


class CryptoValidationError(ValueError):
    """Raised on any Tier 1 cryptographic/framing contract violation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# Normative Binary Encoding Helpers (§2.3)
# ---------------------------------------------------------------------------

def lp(s: str) -> bytes:
    """u32_be(len(utf8(s))) || utf8(s)"""
    b = s.encode("utf-8")
    return struct.pack(">I", len(b)) + b


def opt_i64(v: int | None) -> bytes:
    """0x00 if NULL else 0x01 || i64_be(v)"""
    if v is None:
        return b"\x00"
    return struct.pack(">Bq", 1, v)


def opt_u32(v: int | None) -> bytes:
    """0x00 if NULL else 0x01 || u32_be(v)"""
    if v is None:
        return b"\x00"
    if not (0 <= v <= 0x7FFFFFFF):
        raise CryptoValidationError("INVALID_OPT_U32", f"opt_u32 value {v} outside [0, 2147483647]")
    return struct.pack(">BI", 1, v)


def data_class_code(data_class: str) -> int:
    if data_class == "A":
        return 1
    if data_class == "B":
        return 2
    raise CryptoValidationError("INVALID_DATA_CLASS", f"data_class must be 'A' or 'B', got {data_class!r}")


def has_vertical_code(vertical_datum: str) -> int:
    return 0 if vertical_datum == "NONE_2D" else 1


def uuid_to_bytes16(u: str | UUID) -> bytes:
    return (u if isinstance(u, UUID) else UUID(u)).bytes


# ---------------------------------------------------------------------------
# RFC 8785 JCS (JSON Canonicalization Scheme) with Safe-Int Guardrail (§2.3)
# ---------------------------------------------------------------------------

def _validate_json_value(val: Any) -> None:
    if isinstance(val, bool) or val is None or isinstance(val, str):
        return
    if isinstance(val, int):
        if val < MIN_SAFE_JSON_INT or val > MAX_SAFE_JSON_INT:
            raise CryptoValidationError(
                "UNSAFE_JSON_INTEGER",
                f"Integer {val} outside IEEE-754 safe range [-(2^53-1), +(2^53-1)]",
            )
        return
    if isinstance(val, float):
        if not math.isfinite(val):
            raise CryptoValidationError("INVALID_JSON_FLOAT", "NaN/Inf forbidden in JCS")
        return
    if isinstance(val, list):
        for item in val:
            _validate_json_value(item)
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str):
                raise CryptoValidationError("INVALID_JSON_KEY", "JSON object keys must be strings")
            _validate_json_value(v)
        return
    raise CryptoValidationError("INVALID_JSON_TYPE", f"Unsupported JCS type {type(val).__name__}")


def _jcs_sort_obj(val: Any) -> Any:
    if isinstance(val, dict):
        # RFC 8785 sorts object property names by UTF-16BE code units
        return {
            k: _jcs_sort_obj(val[k])
            for k in sorted(val.keys(), key=lambda s: s.encode("utf-16-be"))
        }
    if isinstance(val, list):
        return [_jcs_sort_obj(v) for v in val]
    return val


def jcs_dumps(obj: Any) -> bytes:
    """Serialize obj to canonical RFC 8785 JCS UTF-8 bytes."""
    _validate_json_value(obj)
    ordered = _jcs_sort_obj(obj)
    return json.dumps(
        ordered,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Salted Commitments (§2.3, §2.4)
# ---------------------------------------------------------------------------

def compute_plaintext_commitment(
    *,
    salt_16b: bytes,
    source_geometry_wkb: bytes,
    props_jcs_utf8: bytes,
) -> bytes:
    if len(salt_16b) != 16:
        raise CryptoValidationError("INVALID_SALT", f"salt_16B must be 16 bytes, got {len(salt_16b)}")
    if len(props_jcs_utf8) > MAX_PROPS_BYTES:
        raise CryptoValidationError("PROPS_TOO_LARGE", f"props_jcs_utf8 exceeds {MAX_PROPS_BYTES} bytes")
    preimage = (
        b"TILBIT9P"
        + b"\x01"
        + salt_16b
        + struct.pack(">I", len(source_geometry_wkb))
        + source_geometry_wkb
        + struct.pack(">I", len(props_jcs_utf8))
        + props_jcs_utf8
    )
    return hashlib.sha256(preimage).digest()


def compute_canonical_geom_commitment(
    *,
    salt_16b: bytes,
    canonical_geometry_wkb: bytes,
) -> bytes:
    if len(salt_16b) != 16:
        raise CryptoValidationError("INVALID_SALT", f"salt_16B must be 16 bytes, got {len(salt_16b)}")
    preimage = (
        b"TILBIT9G"
        + salt_16b
        + struct.pack(">I", len(canonical_geometry_wkb))
        + canonical_geometry_wkb
    )
    return hashlib.sha256(preimage).digest()


def compute_record_commitment(
    *,
    record_id: str,
    dataset_id: str,
    owner_id: str,
    data_class: str,
    visibility: str,
    privacy_tier: str,
    observed_at_us: int,
    source_crs: str,
    coord_epoch_microyr: int | None,
    vertical_datum: str,
    horizontal_accuracy_um: int | None,
    vertical_accuracy_um: int | None,
    sensor_grade: str,
    transform_pipeline_id: str,
    canonical_geom_commitment: bytes,
    plaintext_commitment: bytes,
) -> bytes:
    if len(canonical_geom_commitment) != 32 or len(plaintext_commitment) != 32:
        raise CryptoValidationError("INVALID_COMMITMENT", "Commitments must be 32-byte SHA-256 digests")
    if not (0 <= observed_at_us <= MAX_SAFE_JSON_INT):
        raise CryptoValidationError("INVALID_TIMESTAMP_RANGE", f"observed_at_us {observed_at_us} out of range")
    preimage = (
        b"TILBIT9R"
        + lp(record_id)
        + lp(dataset_id)
        + lp(owner_id)
        + struct.pack(">B", data_class_code(data_class))
        + lp(visibility)
        + lp(privacy_tier)
        + struct.pack(">q", observed_at_us)
        + lp(source_crs)
        + opt_i64(coord_epoch_microyr)
        + lp(vertical_datum)
        + struct.pack(">B", has_vertical_code(vertical_datum))
        + opt_u32(horizontal_accuracy_um)
        + opt_u32(vertical_accuracy_um)
        + lp(sensor_grade)
        + lp(transform_pipeline_id)
        + canonical_geom_commitment
        + plaintext_commitment
    )
    return hashlib.sha256(preimage).digest()


def compute_annotation_sha256(*, salt_16b: bytes, ann_jcs_utf8: bytes) -> bytes:
    if len(salt_16b) != 16:
        raise CryptoValidationError("INVALID_SALT", "salt_16B must be 16 bytes")
    if len(ann_jcs_utf8) > MAX_ANNOTATION_BYTES:
        raise CryptoValidationError("ANNOTATION_TOO_LARGE", f"Annotation exceeds {MAX_ANNOTATION_BYTES} bytes")
    return hashlib.sha256(b"TILBIT9N" + salt_16b + ann_jcs_utf8).digest()


# ---------------------------------------------------------------------------
# Canonical RFC 8949 Deterministic CBOR & vis=enc Row AAD / Envelope (§2.3)
# ---------------------------------------------------------------------------

def encode_row_cbor(
    *,
    props_jcs_utf8: str | bytes,
    salt_16b: bytes,
    canonical_wkb: bytes,
    source_wkb: bytes,
    client_record_id: str | None,
) -> bytes:
    """RFC 8949 §4.2.1 / §4.2.3 Core Deterministic CBOR for vis=enc row plaintext."""
    if len(salt_16b) != 16:
        raise CryptoValidationError("INVALID_SALT", "salt_16B must be 16 bytes")
    p_str = props_jcs_utf8.decode("utf-8") if isinstance(props_jcs_utf8, bytes) else props_jcs_utf8
    payload = {
        "p": p_str,
        "s": salt_16b,
        "cg": canonical_wkb,
        "sg": source_wkb,
        "cid": client_record_id,
    }
    return cbor2.dumps(payload, canonical=True)


def decode_row_cbor(data: bytes) -> dict[str, Any]:
    obj = cbor2.loads(data)
    if not isinstance(obj, dict) or set(obj.keys()) != {"p", "s", "cg", "sg", "cid"}:
        raise CryptoValidationError("INVALID_ROW_CBOR", "Decoded row CBOR missing normative keys")
    return obj


def build_row_aad(
    *,
    dek_id: str | UUID,
    file_nonce_prefix_64b: bytes,
    row_index: int,
    file_id: str,
    dataset_id: str,
    record_id: str,
    owner_id: str,
    data_class: str,
    visibility: str,
    privacy_tier: str,
    observed_at_us: int,
    source_crs: str,
    coord_epoch_microyr: int | None,
    vertical_datum: str,
    transform_pipeline_id: str,
    record_commitment: bytes,
) -> bytes:
    """Collision-free DEK- and nonce-bound TILBIT9A row AAD (§2.3)."""
    if len(file_nonce_prefix_64b) != 8:
        raise CryptoValidationError("INVALID_NONCE_PREFIX", "file_nonce_prefix_64b must be 8 bytes")
    if not (0 <= row_index <= 0xFFFFFFFF):
        raise CryptoValidationError("INVALID_ROW_INDEX", "row_index must be u32")
    if len(record_commitment) != 32:
        raise CryptoValidationError("INVALID_COMMITMENT", "record_commitment must be 32 bytes")
    return (
        b"TILBIT9A"
        + uuid_to_bytes16(dek_id)
        + file_nonce_prefix_64b
        + struct.pack(">I", row_index)
        + lp(file_id)
        + lp(dataset_id)
        + lp(record_id)
        + lp(owner_id)
        + lp(data_class)
        + lp(visibility)
        + lp(privacy_tier)
        + struct.pack(">q", observed_at_us)
        + lp(source_crs)
        + opt_i64(coord_epoch_microyr)
        + lp(vertical_datum)
        + lp(transform_pipeline_id)
        + record_commitment
    )


def row_nonce(file_nonce_prefix_64b: bytes, row_index: int) -> bytes:
    if len(file_nonce_prefix_64b) != 8:
        raise CryptoValidationError("INVALID_NONCE_PREFIX", "file_nonce_prefix_64b must be 8 bytes")
    return file_nonce_prefix_64b + struct.pack(">I", row_index)


def encrypt_row_envelope(
    *,
    dek: bytes,
    file_nonce_prefix_64b: bytes,
    row_index: int,
    row_cbor: bytes,
    aad: bytes,
) -> bytes:
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "AES-256-GCM DEK must be 32 bytes")
    nonce = row_nonce(file_nonce_prefix_64b, row_index)
    return AESGCM(dek).encrypt(nonce, row_cbor, aad)


def decrypt_row_envelope(
    *,
    dek: bytes,
    file_nonce_prefix_64b: bytes,
    row_index: int,
    encrypted_envelope: bytes,
    aad: bytes,
) -> bytes:
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "AES-256-GCM DEK must be 32 bytes")
    nonce = row_nonce(file_nonce_prefix_64b, row_index)
    return AESGCM(dek).decrypt(nonce, encrypted_envelope, aad)


# ---------------------------------------------------------------------------
# Event Annotation Envelope (§2.4)
# ---------------------------------------------------------------------------

def build_annotation_aad(
    *,
    dataset_id: str | UUID,
    event_id: str | UUID,
    dek_id: str | UUID,
) -> bytes:
    return b"TB9-ANN" + uuid_to_bytes16(dataset_id) + uuid_to_bytes16(event_id) + uuid_to_bytes16(dek_id)


def encrypt_annotation(
    *,
    dek: bytes,
    dataset_id: str | UUID,
    event_id: str | UUID,
    dek_id: str | UUID,
    plaintext_jcs: bytes,
    nonce_12b: bytes | None = None,
) -> bytes:
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "DEK must be 32 bytes")
    nonce = os.urandom(12) if nonce_12b is None else nonce_12b
    if len(nonce) != 12:
        raise CryptoValidationError("INVALID_NONCE", "nonce must be 12 bytes")
    aad = build_annotation_aad(dataset_id=dataset_id, event_id=event_id, dek_id=dek_id)
    return nonce + AESGCM(dek).encrypt(nonce, plaintext_jcs, aad)


def decrypt_annotation(
    *,
    dek: bytes,
    dataset_id: str | UUID,
    event_id: str | UUID,
    dek_id: str | UUID,
    encrypted_envelope: bytes,
) -> bytes:
    if len(encrypted_envelope) < 28:
        raise CryptoValidationError("INVALID_ENVELOPE", "Envelope too short")
    nonce = encrypted_envelope[:12]
    ct_tag = encrypted_envelope[12:]
    aad = build_annotation_aad(dataset_id=dataset_id, event_id=event_id, dek_id=dek_id)
    return AESGCM(dek).decrypt(nonce, ct_tag, aad)


# ---------------------------------------------------------------------------
# TB9S Chunked Staging Stream Framing (§2.4)
# ---------------------------------------------------------------------------

def _tb9s_nonce_prefix(staging_dek: bytes, stream_salt: bytes) -> bytes:
    return HKDF(
        algorithm=SHA256(),
        length=4,
        salt=stream_salt,
        info=b"TB9S-NONCE",
    ).derive(staging_dek)


def tb9s_encrypt_stream(
    plaintext: bytes,
    *,
    staging_dek: bytes,
    dataset_id: str | UUID,
    upload_id: str | UUID,
    staging_attempt_id: str | UUID,
    stream_salt: bytes | None = None,
    chunk_bytes: int = TB9S_CHUNK_BYTES,
) -> bytes:
    if len(staging_dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "staging_dek must be 32 bytes")
    salt = os.urandom(16) if stream_salt is None else stream_salt
    if len(salt) != 16:
        raise CryptoValidationError("INVALID_SALT", "stream_salt must be 16 bytes")
    ds_raw = uuid_to_bytes16(dataset_id)
    up_raw = uuid_to_bytes16(upload_id)
    att_raw = uuid_to_bytes16(staging_attempt_id)

    header = b"TB9S" + struct.pack(">BBH", 1, 0, 0) + salt + up_raw + struct.pack(">Q", chunk_bytes)
    assert len(header) == TB9S_HEADER_BYTES

    nonce_prefix = _tb9s_nonce_prefix(staging_dek, salt)
    aes = AESGCM(staging_dek)
    out = [header]

    if len(plaintext) == 0:
        chunks = [b""]
    else:
        chunks = [plaintext[i : i + chunk_bytes] for i in range(0, len(plaintext), chunk_bytes)]

    for i, chunk in enumerate(chunks):
        is_final = 1 if i == len(chunks) - 1 else 0
        nonce = nonce_prefix + struct.pack(">Q", i)
        aad = b"TB9S" + ds_raw + up_raw + att_raw + struct.pack(">QB", i, is_final)
        ct_tag = aes.encrypt(nonce, chunk, aad)
        out.append(struct.pack(">IB", len(chunk), is_final) + ct_tag)
    return b"".join(out)


def tb9s_decrypt_stream(
    framed: bytes,
    *,
    staging_dek: bytes,
    dataset_id: str | UUID,
    upload_id: str | UUID,
    staging_attempt_id: str | UUID,
) -> bytes:
    if len(framed) < TB9S_HEADER_BYTES:
        raise CryptoValidationError("TB9S_TRUNCATED", "Stream shorter than 48-byte header")
    if framed[:4] != b"TB9S":
        raise CryptoValidationError("TB9S_INVALID_MAGIC", "Invalid TB9S magic")
    ver, flags, reserved = struct.unpack(">BBH", framed[4:8])
    if (ver, flags, reserved) != (1, 0, 0):
        raise CryptoValidationError("TB9S_INVALID_HEADER", f"Unexpected version/flags/reserved {(ver, flags, reserved)}")
    salt = framed[8:24]
    up_raw_hdr = framed[24:40]
    (chunk_bytes,) = struct.unpack(">Q", framed[40:48])

    ds_raw = uuid_to_bytes16(dataset_id)
    up_raw = uuid_to_bytes16(upload_id)
    att_raw = uuid_to_bytes16(staging_attempt_id)
    if up_raw_hdr != up_raw:
        raise CryptoValidationError("TB9S_UPLOAD_ID_MISMATCH", "Header upload_id mismatch")

    nonce_prefix = _tb9s_nonce_prefix(staging_dek, salt)
    aes = AESGCM(staging_dek)

    pos = TB9S_HEADER_BYTES
    idx = 0
    seen_final = False
    out: list[bytes] = []

    while pos < len(framed):
        if seen_final:
            raise CryptoValidationError("TB9S_TRAILING_DATA", "Trailing bytes after is_final=1 chunk")
        if pos + 5 > len(framed):
            raise CryptoValidationError("TB9S_TRUNCATED", "Truncated chunk header")
        pt_len, is_final = struct.unpack(">IB", framed[pos : pos + 5])
        if is_final not in (0, 1):
            raise CryptoValidationError("TB9S_INVALID_FINAL_FLAG", f"is_final={is_final}")
        if pt_len > chunk_bytes:
            raise CryptoValidationError("TB9S_CHUNK_TOO_LARGE", f"pt_len {pt_len} > {chunk_bytes}")
        pos += 5
        end = pos + pt_len + 16
        if end > len(framed):
            raise CryptoValidationError("TB9S_TRUNCATED", "Truncated chunk ciphertext/tag")
        ct_tag = framed[pos:end]
        pos = end
        nonce = nonce_prefix + struct.pack(">Q", idx)
        aad = b"TB9S" + ds_raw + up_raw + att_raw + struct.pack(">QB", idx, is_final)
        out.append(aes.decrypt(nonce, ct_tag, aad))
        idx += 1
        if is_final == 1:
            seen_final = True

    if not seen_final:
        raise CryptoValidationError("TB9S_TRUNCATED", "EOF reached before is_final=1 chunk")
    return b"".join(out)


# ---------------------------------------------------------------------------
# KMS Signing Preimages & DEK Wrapping EncryptionContext (§2.3, §2.4)
# ---------------------------------------------------------------------------

def build_kms_encryption_context(
    *,
    dataset_id: str,
    dek_id: str,
    purpose: str,
    write_fence_gen: int,
    file_id: str | None = None,
) -> dict[str, str]:
    """Canonical KMS EncryptionContext (§2.4): 4 keys, or 5 keys iff purpose == 'parquet_file'."""
    ctx = {
        "dataset_id": dataset_id,
        "dek_id": dek_id,
        "purpose": purpose,
        "write_fence_gen": str(write_fence_gen),
    }
    if purpose == "parquet_file":
        if not file_id:
            raise CryptoValidationError("MISSING_FILE_ID", "parquet_file EncryptionContext requires file_id")
        ctx["file_id"] = file_id
    elif file_id is not None:
        raise CryptoValidationError("UNEXPECTED_FILE_ID", f"purpose={purpose} must not include file_id")
    return ctx


def wrap_dek_local(
    *,
    kek: bytes,
    dek: bytes,
    dataset_id: str,
    dek_id: str,
    purpose: str,
    write_fence_gen: int,
    file_id: str | None = None,
    kms_kek_arn: str = "arn:aws:kms:us-east-1:000000000000:key/mrk-tilbit-v9-dek-kek",
) -> dict[str, Any]:
    """Local AES-256-GCM DEK wrap matching §2.4 .key JSON envelope layout."""
    ctx = build_kms_encryption_context(
        dataset_id=dataset_id,
        dek_id=dek_id,
        purpose=purpose,
        write_fence_gen=write_fence_gen,
        file_id=file_id,
    )
    ctx_jcs = jcs_dumps(ctx)
    aad_sha256 = hashlib.sha256(ctx_jcs).hexdigest()
    nonce = os.urandom(12)
    wrapped = nonce + AESGCM(kek).encrypt(nonce, dek, ctx_jcs)
    return {
        "version": 1,
        "dataset_id": dataset_id,
        "dek_id": dek_id,
        "purpose": purpose,
        "write_fence_gen": write_fence_gen,
        "kms_kek_arn": kms_kek_arn,
        "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
        "aad_sha256": aad_sha256,
    }


def unwrap_dek_local(
    *,
    kek: bytes,
    envelope: dict[str, Any],
    expected_dataset_id: str,
    expected_dek_id: str,
    expected_purpose: str,
    expected_write_fence_gen: int,
    expected_file_id: str | None = None,
) -> bytes:
    """Verify envelope header fields + aad_sha256 and unwrap DEK."""
    if (
        envelope.get("dataset_id") != expected_dataset_id
        or envelope.get("dek_id") != expected_dek_id
        or envelope.get("purpose") != expected_purpose
        or envelope.get("write_fence_gen") != expected_write_fence_gen
    ):
        raise CryptoValidationError("DEK_ENVELOPE_MISMATCH", "Envelope header does not match expected metadata")
    ctx = build_kms_encryption_context(
        dataset_id=expected_dataset_id,
        dek_id=expected_dek_id,
        purpose=expected_purpose,
        write_fence_gen=expected_write_fence_gen,
        file_id=expected_file_id,
    )
    ctx_jcs = jcs_dumps(ctx)
    if hashlib.sha256(ctx_jcs).hexdigest() != envelope.get("aad_sha256"):
        raise CryptoValidationError("DEK_AAD_MISMATCH", "Envelope aad_sha256 mismatch")
    raw = base64.b64decode(envelope["wrapped_dek_b64"])
    return AESGCM(kek).decrypt(raw[:12], raw[12:], ctx_jcs)


def compute_anchor_root_sig_digest(
    *,
    anchor_date: str,
    anchor_seq_list_sha256: str,
    leaf_count: int,
    merkle_root: str | None,
    signing_kid: str,
    status: str,
) -> bytes:
    """§2.3 TB9-SIG-ROOT digest: SHA256('TB9-SIG-ROOT' || jcs_utf8)."""
    if status == "EMPTY_DAY" and merkle_root is not None:
        raise CryptoValidationError("INVALID_EMPTY_DAY", "EMPTY_DAY must have merkle_root=None")
    if status == "ANCHORED" and (merkle_root is None or len(merkle_root) != 64):
        raise CryptoValidationError("INVALID_ANCHORED_ROOT", "ANCHORED requires 64-char hex merkle_root")
    payload = {
        "anchor_date": anchor_date,
        "anchor_seq_list_sha256": anchor_seq_list_sha256,
        "leaf_count": leaf_count,
        "merkle_root": merkle_root,
        "signing_kid": signing_kid,
        "status": status,
    }
    return hashlib.sha256(b"TB9-SIG-ROOT" + jcs_dumps(payload)).digest()
