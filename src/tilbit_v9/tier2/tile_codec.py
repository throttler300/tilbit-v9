"""Tier 2/3 Morton-Delta 3D Spatial Tile Codec (TB9T).

Kills Claude Pass 2 Red-Team P1-3 (1,605 GB Postgres NVMe row-per-point overflow)
and raw 3D/LiDAR storage burn while keeping 100% of Tier 1 Irreversible Kernel
contracts intact:
- Exact 0.1 mm ECEF/ITRF2020 quantization (38 bits/axis, 114-bit 3D Morton curve)
- Deterministic Morton sort -> unsigned LEB128 Morton deltas + attribute deltas
- Zstd / zlib / lzma / raw compression selectable per tile
- Storage-native AES-256-GCM encryption with collision-free AAD bound to
  (dataset_id, tile_id, tile_sha256) + optional TB9S streaming wrapper
- Canonical TBM9 RFC 6962 Merkle leaf preimage for verifiable inclusion proofs
"""

from __future__ import annotations

import hashlib
import os
import struct
import zlib
import lzma
from dataclasses import dataclass
from typing import Literal, Sequence
from uuid import UUID

import zstandard as zstd
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tilbit_v9.tier1.crypto import (
    CryptoValidationError,
    lp,
    tb9s_decrypt_stream,
    tb9s_encrypt_stream,
    uuid_to_bytes16,
)
from tilbit_v9.tier1.geodesy import (
    BASE32HEX_ALPHABET,
    ECEF_MAX_M,
    ECEF_MIN_M,
    MORTON_MAX_Q,
    MORTON_SCALE,
    GeodesyValidationError,
    _quantize_axis,
)
from tilbit_v9.tier1.merkle import Tbm9Tree

TB9T_MAGIC = b"TB9T"
TB9T_VERSION = 1
TB9T_ENC_MAGIC = b"TB9E"

CodecName = Literal["raw", "zstd", "zlib", "lzma"]
CODEC_TO_ID: dict[CodecName, int] = {"raw": 0, "zstd": 1, "zlib": 2, "lzma": 3}
ID_TO_CODEC: dict[int, CodecName] = {v: k for k, v in CODEC_TO_ID.items()}

FLAG_HAS_INTENSITY = 1 << 0
FLAG_HAS_CLASSIFICATION = 1 << 1
FLAG_HAS_TIMESTAMP = 1 << 2

# Header: magic(4s) ver(B) codec(B) flags(H) count(I)
#         bbox(6Q=48B) first_morton(2Q=16B) last_morton(2Q=16B)
#         uncomp_len(I) comp_len(I) payload_sha256(32s)
# Total = 4+1+1+2+4 + 48 + 16 + 16 + 4 + 4 + 32 = 132 bytes
_HEADER_STRUCT = struct.Struct(">4sBBHI6Q2Q2QII32s")
TB9T_HEADER_BYTES = _HEADER_STRUCT.size
assert TB9T_HEADER_BYTES == 132


# ---------------------------------------------------------------------------
# Fast Table-Accelerated 114-Bit 3D Morton (Bit-Exact with Tier 1 geodesy.py)
# ---------------------------------------------------------------------------

def _build_spread10() -> tuple[int, ...]:
    tbl = [0] * 1024
    for v in range(1024):
        out = 0
        for b in range(10):
            if (v >> b) & 1:
                out |= 1 << (3 * b)
        tbl[v] = out
    return tuple(tbl)


def _build_compact12() -> tuple[int, ...]:
    tbl = [0] * 4096
    for v in range(4096):
        out = 0
        for b in range(4):
            if (v >> (3 * b)) & 1:
                out |= 1 << b
        tbl[v] = out
    return tuple(tbl)


_SPREAD10 = _build_spread10()
_COMPACT12 = _build_compact12()


def encode_morton_int(qx: int, qy: int, qz: int) -> int:
    """Fast 114-bit 3D Morton integer, bit-exact with Tier 1 encode_morton_114."""
    s = _SPREAD10
    sx = (
        s[qx & 0x3FF]
        | (s[(qx >> 10) & 0x3FF] << 30)
        | (s[(qx >> 20) & 0x3FF] << 60)
        | (s[qx >> 30] << 90)
    )
    sy = (
        s[qy & 0x3FF]
        | (s[(qy >> 10) & 0x3FF] << 30)
        | (s[(qy >> 20) & 0x3FF] << 60)
        | (s[qy >> 30] << 90)
    )
    sz = (
        s[qz & 0x3FF]
        | (s[(qz >> 10) & 0x3FF] << 30)
        | (s[(qz >> 20) & 0x3FF] << 60)
        | (s[qz >> 30] << 90)
    )
    return (sx << 2) | (sy << 1) | sz


def decode_morton_int(m: int) -> tuple[int, int, int]:
    """Inverse of encode_morton_int -> (qx, qy, qz) 38-bit integers."""
    c = _COMPACT12
    mx = m >> 2
    my = m >> 1
    mz = m
    qx = (
        c[mx & 0xFFF]
        | (c[(mx >> 12) & 0xFFF] << 4)
        | (c[(mx >> 24) & 0xFFF] << 8)
        | (c[(mx >> 36) & 0xFFF] << 12)
        | (c[(mx >> 48) & 0xFFF] << 16)
        | (c[(mx >> 60) & 0xFFF] << 20)
        | (c[(mx >> 72) & 0xFFF] << 24)
        | (c[(mx >> 84) & 0xFFF] << 28)
        | (c[(mx >> 96) & 0xFFF] << 32)
        | (c[(mx >> 108) & 0xFFF] << 36)
    )
    qy = (
        c[my & 0xFFF]
        | (c[(my >> 12) & 0xFFF] << 4)
        | (c[(my >> 24) & 0xFFF] << 8)
        | (c[(my >> 36) & 0xFFF] << 12)
        | (c[(my >> 48) & 0xFFF] << 16)
        | (c[(my >> 60) & 0xFFF] << 20)
        | (c[(my >> 72) & 0xFFF] << 24)
        | (c[(my >> 84) & 0xFFF] << 28)
        | (c[(my >> 96) & 0xFFF] << 32)
        | (c[(my >> 108) & 0xFFF] << 36)
    )
    qz = (
        c[mz & 0xFFF]
        | (c[(mz >> 12) & 0xFFF] << 4)
        | (c[(mz >> 24) & 0xFFF] << 8)
        | (c[(mz >> 36) & 0xFFF] << 12)
        | (c[(mz >> 48) & 0xFFF] << 16)
        | (c[(mz >> 60) & 0xFFF] << 20)
        | (c[(mz >> 72) & 0xFFF] << 24)
        | (c[(mz >> 84) & 0xFFF] << 28)
        | (c[(mz >> 96) & 0xFFF] << 32)
        | (c[(mz >> 108) & 0xFFF] << 36)
    )
    return (qx, qy, qz)


def morton_int_to_base32hex(m: int) -> str:
    val = m << 1
    return "".join(BASE32HEX_ALPHABET[(val >> (5 * (22 - i))) & 0x1F] for i in range(23))


# ---------------------------------------------------------------------------
# Varint (Unsigned LEB128) & ZigZag Helpers
# ---------------------------------------------------------------------------

def _encode_uvarints(values: Sequence[int]) -> bytes:
    out = bytearray()
    append = out.append
    for v in values:
        while v >= 0x80:
            append((v & 0x7F) | 0x80)
            v >>= 7
        append(v)
    return bytes(out)


def _decode_uvarints(buf: memoryview, offset: int, count: int) -> tuple[list[int], int]:
    out: list[int] = [0] * count
    pos = offset
    for i in range(count):
        v = 0
        shift = 0
        while True:
            b = buf[pos]
            pos += 1
            v |= (b & 0x7F) << shift
            if b < 0x80:
                break
            shift += 7
        out[i] = v
    return out, pos


def _zigzag_encode(n: int) -> int:
    return (n << 1) if n >= 0 else ((-n << 1) - 1)


def _zigzag_decode(u: int) -> int:
    return (u >> 1) if (u & 1) == 0 else -((u + 1) >> 1)


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

class TileCodecError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True, slots=True)
class SpatialTileBatch:
    """Columnar batch of 3D quantized ECEF points (0.1 mm base units) + optional attributes."""
    qx: list[int]
    qy: list[int]
    qz: list[int]
    intensity: list[int] | None = None        # uint16 [0..65535]
    classification: list[int] | None = None   # uint8 [0..255]
    timestamp_us: list[int] | None = None     # int64 microseconds

    @classmethod
    def from_ecef_meters(
        cls,
        xs: Sequence[float],
        ys: Sequence[float],
        zs: Sequence[float],
        *,
        intensity: Sequence[int] | None = None,
        classification: Sequence[int] | None = None,
        timestamp_us: Sequence[int] | None = None,
    ) -> "SpatialTileBatch":
        n = len(xs)
        if len(ys) != n or len(zs) != n:
            raise TileCodecError("LENGTH_MISMATCH", "xs, ys, zs must have identical length")
        qx = [_quantize_axis(x) for x in xs]
        qy = [_quantize_axis(y) for y in ys]
        qz = [_quantize_axis(z) for z in zs]
        return cls(
            qx=qx,
            qy=qy,
            qz=qz,
            intensity=list(intensity) if intensity is not None else None,
            classification=list(classification) if classification is not None else None,
            timestamp_us=list(timestamp_us) if timestamp_us is not None else None,
        )

    def __len__(self) -> int:
        return len(self.qx)

    def raw_binary_bytes(self) -> int:
        """Uncompressed packed binary size: 3 x int64 (24B) + optional uint16(2B) + uint8(1B) + int64(8B)."""
        per_pt = 24
        if self.intensity is not None:
            per_pt += 2
        if self.classification is not None:
            per_pt += 1
        if self.timestamp_us is not None:
            per_pt += 8
        return len(self.qx) * per_pt


@dataclass(frozen=True, slots=True)
class EncodedTile:
    data: bytes
    tile_sha256: bytes
    payload_sha256: bytes
    codec: CodecName
    point_count: int
    raw_binary_bytes: int
    uncompressed_delta_bytes: int
    compressed_bytes: int
    bbox: tuple[int, int, int, int, int, int]  # (min_qx, min_qy, min_qz, max_qx, max_qy, max_qz)
    first_morton: int
    last_morton: int

    @property
    def bytes_per_point(self) -> float:
        return self.compressed_bytes / self.point_count

    @property
    def compression_ratio_vs_raw_binary(self) -> float:
        return self.raw_binary_bytes / self.compressed_bytes


# ---------------------------------------------------------------------------
# TB9T Encode / Decode
# ---------------------------------------------------------------------------

def _compress(data: bytes, codec: CodecName, zstd_level: int = 3) -> bytes:
    if codec == "raw":
        return data
    if codec == "zstd":
        return zstd.ZstdCompressor(level=zstd_level).compress(data)
    if codec == "zlib":
        return zlib.compress(data, level=6)
    if codec == "lzma":
        return lzma.compress(data, preset=3)
    raise TileCodecError("UNSUPPORTED_CODEC", f"Unknown codec {codec!r}")


def _decompress(data: bytes, codec: CodecName, expected_len: int) -> bytes:
    if codec == "raw":
        out = data
    elif codec == "zstd":
        out = zstd.ZstdDecompressor().decompress(data, max_output_size=expected_len + 1024)
    elif codec == "zlib":
        out = zlib.decompress(data)
    elif codec == "lzma":
        out = lzma.decompress(data)
    else:
        raise TileCodecError("UNSUPPORTED_CODEC", f"Unknown codec {codec!r}")
    if len(out) != expected_len:
        raise TileCodecError(
            "DECOMPRESSED_LEN_MISMATCH",
            f"Expected {expected_len} bytes, got {len(out)}",
        )
    return out


def encode_tile_tb9t(
    batch: SpatialTileBatch,
    *,
    codec: CodecName = "zstd",
    zstd_level: int = 3,
) -> EncodedTile:
    """Sort points deterministically along 114-bit 3D Morton curve, delta-encode, and compress into TB9T."""
    n = len(batch)
    if n == 0:
        raise TileCodecError("EMPTY_TILE", "Cannot encode empty tile")

    qx = batch.qx
    qy = batch.qy
    qz = batch.qz
    has_int = batch.intensity is not None
    has_cls = batch.classification is not None
    has_ts = batch.timestamp_us is not None

    flags = (
        (FLAG_HAS_INTENSITY if has_int else 0)
        | (FLAG_HAS_CLASSIFICATION if has_cls else 0)
        | (FLAG_HAS_TIMESTAMP if has_ts else 0)
    )

    # Compute 114-bit Morton integer for every point and sort deterministically
    mortons = [encode_morton_int(qx[i], qy[i], qz[i]) for i in range(n)]

    # Deterministic tie-breaking on attributes guarantees identical bytes for identical point sets
    if has_ts or has_cls or has_int:
        ts_arr = batch.timestamp_us
        cls_arr = batch.classification
        int_arr = batch.intensity
        order = sorted(
            range(n),
            key=lambda i: (
                mortons[i],
                ts_arr[i] if ts_arr is not None else 0,
                cls_arr[i] if cls_arr is not None else 0,
                int_arr[i] if int_arr is not None else 0,
            ),
        )
    else:
        order = sorted(range(n), key=mortons.__getitem__)

    sorted_m = [mortons[i] for i in order]
    first_m = sorted_m[0]
    last_m = sorted_m[-1]

    # Unsigned Morton deltas: d[0] = 0 (first_m is in header), d[i] = sorted_m[i] - sorted_m[i-1] >= 0
    m_deltas = [0] * (n - 1)
    prev = first_m
    for idx in range(1, n):
        cur = sorted_m[idx]
        m_deltas[idx - 1] = cur - prev
        prev = cur

    chunks: list[bytes] = [_encode_uvarints(m_deltas)]

    # Optional attribute delta streams (columnar for high Zstd compressibility)
    if has_int:
        assert batch.intensity is not None
        arr = [batch.intensity[i] for i in order]
        deltas = [arr[0]]
        for idx in range(1, n):
            deltas.append(_zigzag_encode(arr[idx] - arr[idx - 1]))
        chunks.append(_encode_uvarints(deltas))

    if has_cls:
        assert batch.classification is not None
        # Raw uint8 stream in Morton order compresses extraordinarily well under Zstd (runs of ground/building)
        chunks.append(bytes(batch.classification[i] for i in order))

    if has_ts:
        assert batch.timestamp_us is not None
        arr = [batch.timestamp_us[i] for i in order]
        # Store first timestamp as signed int64, then zigzag-varint deltas
        ts_deltas = [_zigzag_encode(arr[idx] - arr[idx - 1]) for idx in range(1, n)]
        chunks.append(struct.pack(">q", arr[0]) + _encode_uvarints(ts_deltas))

    uncompressed_payload = b"".join(chunks)
    payload_sha256 = hashlib.sha256(uncompressed_payload).digest()
    compressed_payload = _compress(uncompressed_payload, codec, zstd_level=zstd_level)

    min_qx, max_qx = min(qx), max(qx)
    min_qy, max_qy = min(qy), max(qy)
    min_qz, max_qz = min(qz), max(qz)

    header = _HEADER_STRUCT.pack(
        TB9T_MAGIC,
        TB9T_VERSION,
        CODEC_TO_ID[codec],
        flags,
        n,
        min_qx,
        min_qy,
        min_qz,
        max_qx,
        max_qy,
        max_qz,
        first_m >> 64,
        first_m & 0xFFFFFFFFFFFFFFFF,
        last_m >> 64,
        last_m & 0xFFFFFFFFFFFFFFFF,
        len(uncompressed_payload),
        len(compressed_payload),
        payload_sha256,
    )
    tile_bytes = header + compressed_payload
    tile_sha256 = hashlib.sha256(tile_bytes).digest()

    return EncodedTile(
        data=tile_bytes,
        tile_sha256=tile_sha256,
        payload_sha256=payload_sha256,
        codec=codec,
        point_count=n,
        raw_binary_bytes=batch.raw_binary_bytes(),
        uncompressed_delta_bytes=len(uncompressed_payload),
        compressed_bytes=len(tile_bytes),
        bbox=(min_qx, min_qy, min_qz, max_qx, max_qy, max_qz),
        first_morton=first_m,
        last_morton=last_m,
    )


def decode_tile_tb9t(tile_bytes: bytes) -> tuple[SpatialTileBatch, dict[str, object]]:
    """Verify TB9T header + SHA-256 payload digest and reconstruct exact 0.1 mm quantized 3D points."""
    if len(tile_bytes) < TB9T_HEADER_BYTES:
        raise TileCodecError("TRUNCATED_TILE", "Tile shorter than 132-byte TB9T header")

    (
        magic,
        ver,
        codec_id,
        flags,
        n,
        min_qx,
        min_qy,
        min_qz,
        max_qx,
        max_qy,
        max_qz,
        first_hi,
        first_lo,
        last_hi,
        last_lo,
        uncomp_len,
        comp_len,
        expected_payload_sha256,
    ) = _HEADER_STRUCT.unpack_from(tile_bytes, 0)

    if magic != TB9T_MAGIC:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB9T, got {magic!r}")
    if ver != TB9T_VERSION:
        raise TileCodecError("UNSUPPORTED_VERSION", f"Unsupported TB9T version {ver}")
    if codec_id not in ID_TO_CODEC:
        raise TileCodecError("UNSUPPORTED_CODEC", f"Unknown codec id {codec_id}")
    if len(tile_bytes) != TB9T_HEADER_BYTES + comp_len:
        raise TileCodecError("LENGTH_MISMATCH", "Tile byte length does not match header compressed_len")
    if n == 0:
        raise TileCodecError("EMPTY_TILE", "Header point_count is 0")

    codec = ID_TO_CODEC[codec_id]
    uncompressed = _decompress(tile_bytes[TB9T_HEADER_BYTES:], codec, uncomp_len)
    actual_sha = hashlib.sha256(uncompressed).digest()
    if actual_sha != expected_payload_sha256:
        raise TileCodecError("PAYLOAD_SHA256_MISMATCH", "Corrupted TB9T payload digest")

    mv = memoryview(uncompressed)
    m_deltas, pos = _decode_uvarints(mv, 0, n - 1)

    first_m = (first_hi << 64) | first_lo
    last_m = (last_hi << 64) | last_lo

    qx = [0] * n
    qy = [0] * n
    qz = [0] * n
    cur = first_m
    qx[0], qy[0], qz[0] = decode_morton_int(cur)
    for idx in range(1, n):
        cur += m_deltas[idx - 1]
        qx[idx], qy[idx], qz[idx] = decode_morton_int(cur)
    if cur != last_m:
        raise TileCodecError("MORTON_END_MISMATCH", "Reconstructed last Morton key does not match header")

    intensity: list[int] | None = None
    classification: list[int] | None = None
    timestamp_us: list[int] | None = None

    if flags & FLAG_HAS_INTENSITY:
        raw_d, pos = _decode_uvarints(mv, pos, n)
        intensity = [0] * n
        val = raw_d[0]
        intensity[0] = val
        for idx in range(1, n):
            val += _zigzag_decode(raw_d[idx])
            intensity[idx] = val

    if flags & FLAG_HAS_CLASSIFICATION:
        classification = list(mv[pos : pos + n])
        pos += n

    if flags & FLAG_HAS_TIMESTAMP:
        (ts0,) = struct.unpack_from(">q", mv, pos)
        pos += 8
        raw_td, pos = _decode_uvarints(mv, pos, n - 1)
        timestamp_us = [0] * n
        val = ts0
        timestamp_us[0] = val
        for idx in range(1, n):
            val += _zigzag_decode(raw_td[idx - 1])
            timestamp_us[idx] = val

    if pos != uncomp_len:
        raise TileCodecError("TRAILING_BYTES", f"Unconsumed {uncomp_len - pos} bytes in TB9T payload")

    meta = {
        "codec": codec,
        "point_count": n,
        "bbox": (min_qx, min_qy, min_qz, max_qx, max_qy, max_qz),
        "first_morton": first_m,
        "last_morton": last_m,
        "payload_sha256": expected_payload_sha256,
        "tile_sha256": hashlib.sha256(tile_bytes).digest(),
    }
    return SpatialTileBatch(
        qx=qx,
        qy=qy,
        qz=qz,
        intensity=intensity,
        classification=classification,
        timestamp_us=timestamp_us,
    ), meta


# ---------------------------------------------------------------------------
# Storage-Native Encryption (AES-256-GCM + AAD) & TBM9 Merkle Proof Integration
# ---------------------------------------------------------------------------

def build_tile_aad(*, dataset_id: str | UUID, tile_id: str, tile_sha256: bytes) -> bytes:
    if len(tile_sha256) != 32:
        raise CryptoValidationError("INVALID_HASH", "tile_sha256 must be 32 bytes")
    return b"TB9T-ENC-V1" + uuid_to_bytes16(dataset_id) + lp(tile_id) + tile_sha256


def encrypt_tile_tb9t(
    tile_bytes: bytes,
    *,
    dek: bytes,
    dataset_id: str | UUID,
    tile_id: str,
    nonce_12b: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt a TB9T tile with AES-256-GCM bound to (dataset_id, tile_id, tile_sha256).

    Returns (encrypted_envelope, tile_sha256).
    """
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "DEK must be 32 bytes")
    tile_sha256 = hashlib.sha256(tile_bytes).digest()
    nonce = os.urandom(12) if nonce_12b is None else nonce_12b
    if len(nonce) != 12:
        raise CryptoValidationError("INVALID_NONCE", "nonce must be 12 bytes")
    aad = build_tile_aad(dataset_id=dataset_id, tile_id=tile_id, tile_sha256=tile_sha256)
    ct_tag = AESGCM(dek).encrypt(nonce, tile_bytes, aad)
    return TB9T_ENC_MAGIC + nonce + tile_sha256 + ct_tag, tile_sha256


def decrypt_tile_tb9t(
    encrypted_envelope: bytes,
    *,
    dek: bytes,
    dataset_id: str | UUID,
    tile_id: str,
    expected_tile_sha256: bytes | None = None,
) -> bytes:
    """Decrypt and verify a TB9E encrypted tile envelope (fails closed on any tamper)."""
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "DEK must be 32 bytes")
    if len(encrypted_envelope) < 4 + 12 + 32 + 16:
        raise CryptoValidationError("INVALID_ENVELOPE", "Encrypted tile envelope too short")
    if encrypted_envelope[:4] != TB9T_ENC_MAGIC:
        raise CryptoValidationError("INVALID_MAGIC", "Expected TB9E encrypted tile magic")
    nonce = encrypted_envelope[4:16]
    tile_sha256 = encrypted_envelope[16:48]
    if expected_tile_sha256 is not None and tile_sha256 != expected_tile_sha256:
        raise CryptoValidationError("TILE_HASH_MISMATCH", "Envelope tile_sha256 mismatch")
    ct_tag = encrypted_envelope[48:]
    aad = build_tile_aad(dataset_id=dataset_id, tile_id=tile_id, tile_sha256=tile_sha256)
    plaintext = AESGCM(dek).decrypt(nonce, ct_tag, aad)
    if hashlib.sha256(plaintext).digest() != tile_sha256:
        raise CryptoValidationError("PLAINTEXT_HASH_MISMATCH", "Decrypted tile hash mismatch")
    return plaintext


def compute_tile_merkle_preimage(
    *,
    dataset_id: str | UUID,
    tile_id: str,
    encoded: EncodedTile,
) -> bytes:
    """Build canonical TBM9 leaf preimage for a TB9T spatial tile."""
    min_qx, min_qy, min_qz, max_qx, max_qy, max_qz = encoded.bbox
    return (
        b"TB9-TILE-V1"
        + uuid_to_bytes16(dataset_id)
        + lp(tile_id)
        + encoded.tile_sha256
        + encoded.payload_sha256
        + struct.pack(">I6Q", encoded.point_count, min_qx, min_qy, min_qz, max_qx, max_qy, max_qz)
    )


def build_tile_merkle_tree(
    *,
    dataset_id: str | UUID,
    tiles: Sequence[tuple[str, EncodedTile]],
) -> Tbm9Tree:
    """Build a Tier 1 TBM9 RFC 6962 Merkle tree over a sequence of (tile_id, EncodedTile)."""
    preimages = [
        compute_tile_merkle_preimage(dataset_id=dataset_id, tile_id=tid, encoded=enc)
        for tid, enc in tiles
    ]
    return Tbm9Tree.from_leaf_preimages(preimages)
