"""Tier 2/3 Next-Gen Patent-Free Compound 3D/4D Codec (TB9C).

Implements Tilbit v9's plug-and-play spatial + temporal compression stack directly
underneath the locked Draft 31 Tier 1 Irreversible Kernel (ITRF2020/ECEF 0.1 mm
quantization, 114-bit Morton addressing, TB9S AES-256-GCM encryption, and TBM9
RFC 6962 Merkle inclusion proofs) with ZERO Tier 1 changes and ZERO GPU burn:

1. TB9C-BASE (Single-Scan Adaptive Spatial Codec):
   - Vectorized NumPy 114-bit Morton sorting (bit-exact with Tier 1 geodesy.py).
   - Partitions tiles into deterministic 4,096-point blocks and automatically
     picks the smaller of:
     * Mode 0: Local 0.1 mm Morton-delta + byte-plane transpose + Zstd.
     * Mode 1: Manifold Surface Predictor — fast 3x3 PCA plane fit with exact
       fixed-point integer arithmetic (w_pred = (a*u + b*v + c) >> 16) +
       exact lossless integer residual r_w + 2D (du, dv) deltas + byte-plane
       transpose + Zstd.
   - Supports Class A (100% bit-exact 0.1 mm lossless, 0.0 mm max error,
     SHA-256 verified) AND Class B (bounded-error modeled, e.g., 1 cm / 5 cm).

2. TB9C-DELTA (4D Temporal Tile-DAG over Unchanging ECEF Coordinates):
   - Content-addressed tile DAG across repeat scans of the same ECEF grid:
     * Unchanged tiles -> 0 payload bytes (32-byte content-hash pointer).
     * Partially changed tiles -> sparse sorted-Morton set-diff
       (removed parent indices + added points encoded via TB9C-BASE).
     * Read-amplification guardrails: automatic TB9C-BASE keyframe promotion
       whenever delta_bytes > 50% of base OR chain depth > 4 hops.
   - Bit-exact random-access reconstruction of any scan t (t = 1..100).

3. Tier 1 Crypto & Proof Binding:
   - Native TB9S AES-256-GCM streaming encryption/decryption.
   - TBM9 RFC 6962 Merkle tree + inclusion proof verification over tile digests.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Literal, Sequence
from uuid import UUID

import numpy as np
import zstandard as zstd

from tilbit_v9.tier1.crypto import (
    CryptoValidationError,
    lp,
    tb9s_decrypt_stream,
    tb9s_encrypt_stream,
    uuid_to_bytes16,
)
from tilbit_v9.tier1.merkle import Tbm9Tree
from tilbit_v9.tier2.tile_codec import (
    FLAG_HAS_CLASSIFICATION,
    FLAG_HAS_INTENSITY,
    FLAG_HAS_TIMESTAMP,
    SpatialTileBatch,
    TileCodecError,
    _SPREAD10,
    _COMPACT12,
)

# ---------------------------------------------------------------------------
# Wire Format Constants
# ---------------------------------------------------------------------------

TB9C_BASE_MAGIC = b"TB9C"
TB9C_DELTA_MAGIC = b"TB9D"
TB9C_VERSION = 1

DEFAULT_BLOCK_SIZE = 4096
MAX_DELTA_DEPTH = 4
DELTA_KEYFRAME_RATIO = 0.50

MODE_MORTON_TRANSPOSE = 0
MODE_PCA_PLANE_RESIDUAL = 1

# Fixed-point shift for exact integer plane prediction: w_pred = (a*u + b*v + c) >> 16
_PLANE_SHIFT = 16
_PLANE_SCALE = 1 << _PLANE_SHIFT

# TB9C-BASE Header:
# magic(4s) ver(B) zstd_level(B) flags(H) count(I) block_size(I) quant_step(I)
# bbox(6Q=48B) points_sha256(32s) payload_len(I)
# Total = 4+1+1+2+4+4+4 + 48 + 32 + 4 = 104 bytes
_BASE_HEADER = struct.Struct(">4sBBHIII6Q32sI")
TB9C_BASE_HEADER_BYTES = _BASE_HEADER.size
assert TB9C_BASE_HEADER_BYTES == 104

# TB9C-DELTA Header:
# magic(4s) ver(B) depth(B) flags(H) quant_step(I)
# parent_hash(32s) base_hash(32s) points_sha256(32s)
# removed_count(I) removed_comp_len(I) added_len(I)
# Total = 4+1+1+2+4 + 32+32+32 + 4+4+4 = 120 bytes
_DELTA_HEADER = struct.Struct(">4sBBHI32s32s32sIII")
TB9C_DELTA_HEADER_BYTES = _DELTA_HEADER.size
assert TB9C_DELTA_HEADER_BYTES == 120

# Vectorized NumPy lookup tables (bit-exact with Tier 1 114-bit Morton)
_SPREAD10_NP = np.array(_SPREAD10, dtype=np.uint64)
_COMPACT12_NP = np.array(_COMPACT12, dtype=np.uint64)

PrecisionClass = Literal["ClassA", "ClassB"]


# ---------------------------------------------------------------------------
# Vectorized 114-bit Morton & Canonical Ordering
# ---------------------------------------------------------------------------

def morton_114_split_np(
    qx: np.ndarray, qy: np.ndarray, qz: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """Vectorized 114-bit Morton encoding split into (m_hi: 54-bit uint64, m_lo: 60-bit uint64).

    Bit-exact with Tier 1 encode_morton_114: m_114 = (int(m_hi) << 60) | int(m_lo).
    """
    ux = qx.astype(np.uint64, copy=False)
    uy = qy.astype(np.uint64, copy=False)
    uz = qz.astype(np.uint64, copy=False)
    s = _SPREAD10_NP

    sx_lo = s[ux & 0x3FF] | (s[(ux >> 10) & 0x3FF] << 30)
    sy_lo = s[uy & 0x3FF] | (s[(uy >> 10) & 0x3FF] << 30)
    sz_lo = s[uz & 0x3FF] | (s[(uz >> 10) & 0x3FF] << 30)
    m_lo = (sx_lo << 2) | (sy_lo << 1) | sz_lo

    sx_hi = s[(ux >> 20) & 0x3FF] | (s[(ux >> 30) & 0xFF] << 30)
    sy_hi = s[(uy >> 20) & 0x3FF] | (s[(uy >> 30) & 0xFF] << 30)
    sz_hi = s[(uz >> 20) & 0x3FF] | (s[(uz >> 30) & 0xFF] << 30)
    m_hi = (sx_hi << 2) | (sy_hi << 1) | sz_hi
    return m_hi, m_lo


def morton_114_decode_split_np(
    m_hi: np.ndarray, m_lo: np.ndarray
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Inverse of morton_114_split_np -> (qx, qy, qz) as int64 arrays."""
    c = _COMPACT12_NP

    def _compact_axis(hi: np.ndarray, lo: np.ndarray) -> np.ndarray:
        lo_part = (
            c[lo & 0xFFF]
            | (c[(lo >> 12) & 0xFFF] << 4)
            | (c[(lo >> 24) & 0xFFF] << 8)
            | (c[(lo >> 36) & 0xFFF] << 12)
            | (c[(lo >> 48) & 0xFFF] << 16)
        )
        hi_part = (
            c[hi & 0xFFF]
            | (c[(hi >> 12) & 0xFFF] << 4)
            | (c[(hi >> 24) & 0xFFF] << 8)
            | (c[(hi >> 36) & 0xFFF] << 12)
            | (c[(hi >> 48) & 0xFFF] << 16)
        )
        return (lo_part | (hi_part << 20)).astype(np.int64)

    qx = _compact_axis(m_hi >> 2, m_lo >> 2)
    qy = _compact_axis(m_hi >> 1, m_lo >> 1)
    qz = _compact_axis(m_hi, m_lo)
    return qx, qy, qz


@dataclass(slots=True)
class CanonicalTileArrays:
    """Sorted canonical columnar NumPy representation of a SpatialTileBatch."""
    qx: np.ndarray                      # int64
    qy: np.ndarray                      # int64
    qz: np.ndarray                      # int64
    m_hi: np.ndarray                    # uint64 (54-bit)
    m_lo: np.ndarray                    # uint64 (60-bit)
    intensity: np.ndarray | None = None       # uint16
    classification: np.ndarray | None = None  # uint8
    timestamp_us: np.ndarray | None = None    # int64

    def __len__(self) -> int:
        return int(self.qx.shape[0])

    def to_batch(self) -> SpatialTileBatch:
        return SpatialTileBatch(
            qx=self.qx.tolist(),
            qy=self.qy.tolist(),
            qz=self.qz.tolist(),
            intensity=self.intensity.tolist() if self.intensity is not None else None,
            classification=self.classification.tolist() if self.classification is not None else None,
            timestamp_us=self.timestamp_us.tolist() if self.timestamp_us is not None else None,
        )

    def points_sha256(self) -> bytes:
        """Deterministic SHA-256 over the sorted canonical point arrays."""
        h = hashlib.sha256()
        h.update(b"TB9C-CANON-V1")
        h.update(struct.pack(">I", len(self)))
        h.update(self.qx.astype("<i8", copy=False).tobytes())
        h.update(self.qy.astype("<i8", copy=False).tobytes())
        h.update(self.qz.astype("<i8", copy=False).tobytes())
        if self.intensity is not None:
            h.update(b"I")
            h.update(self.intensity.astype("<u2", copy=False).tobytes())
        if self.classification is not None:
            h.update(b"C")
            h.update(self.classification.astype("<u1", copy=False).tobytes())
        if self.timestamp_us is not None:
            h.update(b"T")
            h.update(self.timestamp_us.astype("<i8", copy=False).tobytes())
        return h.digest()

    def raw_binary_bytes(self) -> int:
        per_pt = 24
        if self.intensity is not None:
            per_pt += 2
        if self.classification is not None:
            per_pt += 1
        if self.timestamp_us is not None:
            per_pt += 8
        return len(self) * per_pt


def canonicalize_batch(
    batch: SpatialTileBatch | CanonicalTileArrays,
) -> CanonicalTileArrays:
    """Sort a SpatialTileBatch into canonical 114-bit Morton order."""
    if isinstance(batch, CanonicalTileArrays):
        return batch
    n = len(batch)
    if n == 0:
        raise TileCodecError("EMPTY_TILE", "Cannot encode empty tile")

    qx = np.asarray(batch.qx, dtype=np.int64)
    qy = np.asarray(batch.qy, dtype=np.int64)
    qz = np.asarray(batch.qz, dtype=np.int64)
    m_hi, m_lo = morton_114_split_np(qx, qy, qz)

    int_arr = np.asarray(batch.intensity, dtype=np.uint16) if batch.intensity is not None else None
    cls_arr = np.asarray(batch.classification, dtype=np.uint8) if batch.classification is not None else None
    ts_arr = np.asarray(batch.timestamp_us, dtype=np.int64) if batch.timestamp_us is not None else None

    # np.lexsort sorts by last key first: primary=(m_hi, m_lo), tie-break=(ts, cls, int)
    keys: list[np.ndarray] = []
    if int_arr is not None:
        keys.append(int_arr)
    if cls_arr is not None:
        keys.append(cls_arr)
    if ts_arr is not None:
        keys.append(ts_arr)
    keys.append(m_lo)
    keys.append(m_hi)

    order = np.lexsort(tuple(keys))
    return CanonicalTileArrays(
        qx=qx[order],
        qy=qy[order],
        qz=qz[order],
        m_hi=m_hi[order],
        m_lo=m_lo[order],
        intensity=int_arr[order] if int_arr is not None else None,
        classification=cls_arr[order] if cls_arr is not None else None,
        timestamp_us=ts_arr[order] if ts_arr is not None else None,
    )


# ---------------------------------------------------------------------------
# Byte-Plane Transpose & ZigZag Helpers (Vectorized)
# ---------------------------------------------------------------------------

def _zigzag_encode_np(arr: np.ndarray) -> np.ndarray:
    """Signed int64 -> unsigned uint64 zigzag encoding."""
    a = arr.astype(np.int64, copy=False)
    return ((a << 1) ^ (a >> 63)).astype(np.uint64)


def _zigzag_decode_np(arr: np.ndarray) -> np.ndarray:
    """Unsigned uint64 -> signed int64 zigzag decoding."""
    u = arr.astype(np.uint64, copy=False)
    return ((u >> np.uint64(1)).astype(np.int64)) ^ (-(u & np.uint64(1)).astype(np.int64))


def _min_uint_width(arr: np.ndarray) -> int:
    """Smallest byte width in {0, 1, 2, 4, 8} holding max(arr). 0 means all zeros."""
    if arr.size == 0:
        return 0
    mx = int(arr.max())
    if mx == 0:
        return 0
    if mx <= 0xFF:
        return 1
    if mx <= 0xFFFF:
        return 2
    if mx <= 0xFFFFFFFF:
        return 4
    return 8


def _pack_transposed_uint(arr: np.ndarray) -> tuple[int, bytes]:
    """Pack unsigned integer array at minimal width with byte-plane transpose."""
    w = _min_uint_width(arr)
    if w == 0 or arr.size == 0:
        return 0, b""
    dtype_map = {1: "<u1", 2: "<u2", 4: "<u4", 8: "<u8"}
    raw = arr.astype(dtype_map[w], copy=False)
    if w == 1:
        return 1, raw.tobytes()
    # View as (N, w) bytes, transpose to (w, N) so MSB planes sit contiguously
    planes = np.ascontiguousarray(raw.view(np.uint8).reshape(-1, w).T)
    return w, planes.tobytes()


def _unpack_transposed_uint(buf: memoryview, offset: int, count: int, width: int) -> tuple[np.ndarray, int]:
    """Inverse of _pack_transposed_uint -> uint64 array of length count."""
    if width == 0 or count == 0:
        return np.zeros(count, dtype=np.uint64), offset
    nbytes = count * width
    raw_bytes = buf[offset : offset + nbytes]
    if len(raw_bytes) != nbytes:
        raise TileCodecError("TRUNCATED_STREAM", f"Expected {nbytes} bytes, got {len(raw_bytes)}")
    if width == 1:
        out = np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.uint64)
        return out, offset + nbytes
    planes = np.frombuffer(raw_bytes, dtype=np.uint8).reshape(width, count)
    interleaved = np.ascontiguousarray(planes.T)
    dtype_map = {2: "<u2", 4: "<u4", 8: "<u8"}
    out = interleaved.view(dtype_map[width]).reshape(count).astype(np.uint64)
    return out, offset + nbytes


# ---------------------------------------------------------------------------
# Block Encoders: Mode 0 (Morton-Delta Transpose) & Mode 1 (PCA Plane Residual)
# ---------------------------------------------------------------------------

def _encode_block_mode0(
    m_hi: np.ndarray,
    m_lo: np.ndarray,
    cctx: zstd.ZstdCompressor,
) -> bytes:
    """Mode 0: 114-bit Morton deltas + byte-plane transpose + Zstd."""
    n = int(m_hi.shape[0])
    first_hi = int(m_hi[0])
    first_lo = int(m_lo[0])

    if n == 1:
        hdr = struct.pack(">BBQQBB", MODE_MORTON_TRANSPOSE, 0, first_hi, first_lo, 0, 0)
        return hdr + struct.pack(">II", 0, 0)

    # Exact 114-bit subtraction: (m_hi[i], m_lo[i]) - (m_hi[i-1], m_lo[i-1])
    # Note m_lo is 60-bit (< 2^60), so borrow occurs iff m_lo[i] < m_lo[i-1]
    lo_cur = m_lo[1:]
    lo_prev = m_lo[:-1]
    borrow = (lo_cur < lo_prev).astype(np.uint64)
    d_lo = (lo_cur + (borrow << np.uint64(60))) - lo_prev
    d_hi = m_hi[1:] - m_hi[:-1] - borrow

    w_hi, b_hi = _pack_transposed_uint(d_hi)
    w_lo, b_lo = _pack_transposed_uint(d_lo)
    raw = b_hi + b_lo
    comp = cctx.compress(raw) if raw else b""

    # Header: mode(B) pad(B) first_hi(Q) first_lo(Q) w_hi(B) w_lo(B) raw_len(I) comp_len(I)
    return struct.pack(
        ">BBQQBBII",
        MODE_MORTON_TRANSPOSE,
        0,
        first_hi,
        first_lo,
        w_hi,
        w_lo,
        len(raw),
        len(comp),
    ) + comp


def _decode_block_mode0(
    mv: memoryview, offset: int, n: int, dctx: zstd.ZstdDecompressor
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int]:
    mode, _, first_hi, first_lo, w_hi, w_lo, raw_len, comp_len = struct.unpack_from(
        ">BBQQBBII", mv, offset
    )
    assert mode == MODE_MORTON_TRANSPOSE
    pos = offset + 28
    if n == 1:
        m_hi = np.array([first_hi], dtype=np.uint64)
        m_lo = np.array([first_lo], dtype=np.uint64)
        qx, qy, qz = morton_114_decode_split_np(m_hi, m_lo)
        return qx, qy, qz, pos

    raw = dctx.decompress(bytes(mv[pos : pos + comp_len]), max_output_size=raw_len + 64) if comp_len else b""
    pos += comp_len
    if len(raw) != raw_len:
        raise TileCodecError("DECOMPRESSED_LEN_MISMATCH", f"Mode 0 expected {raw_len}, got {len(raw)}")
    rmv = memoryview(raw)
    d_hi, rpos = _unpack_transposed_uint(rmv, 0, n - 1, w_hi)
    d_lo, rpos = _unpack_transposed_uint(rmv, rpos, n - 1, w_lo)

    # Reconstruct 114-bit Morton via cumulative sum with 60-bit carry propagation
    # Use uint64 cumulative sum on d_lo split if needed, or exact 60-bit carry loop in numpy
    m_lo_all = np.empty(n, dtype=np.uint64)
    m_hi_all = np.empty(n, dtype=np.uint64)
    m_lo_all[0] = np.uint64(first_lo)
    m_hi_all[0] = np.uint64(first_hi)

    # Exact carry-free accumulation using Python ints only if sum(d_lo) could overflow uint64,
    # otherwise fast vectorized np.cumsum!
    # Max sum of 4096 60-bit values could exceed 64 bits; split d_lo into 30-bit halves for 100% overflow-free NumPy!
    lo_low = d_lo & np.uint64(0x3FFFFFFF)
    lo_high = d_lo >> np.uint64(30)
    f_low = np.uint64(first_lo & 0x3FFFFFFF)
    f_high = np.uint64(first_lo >> 30)

    cum_low = f_low + np.cumsum(lo_low, dtype=np.uint64)
    carry1 = cum_low >> np.uint64(30)
    res_low = cum_low & np.uint64(0x3FFFFFFF)

    cum_high = f_high + np.cumsum(lo_high, dtype=np.uint64) + carry1
    carry2 = cum_high >> np.uint64(30)
    res_high = cum_high & np.uint64(0x3FFFFFFF)

    m_lo_all[1:] = res_low | (res_high << np.uint64(30))
    m_hi_all[1:] = np.uint64(first_hi) + np.cumsum(d_hi, dtype=np.uint64) + carry2

    qx, qy, qz = morton_114_decode_split_np(m_hi_all, m_lo_all)
    return qx, qy, qz, pos


def _fit_integer_plane(
    dx: np.ndarray, dy: np.ndarray, dz: np.ndarray
) -> tuple[int, int, int, int]:
    """Fast 3x3 covariance PCA plane fit returning (dom_axis, a_fp, b_fp, c_fp).

    Uses exact fixed-point integer arithmetic: w_pred = (a_fp * u + b_fp * v + c_fp) >> 16
    so encoder and decoder agree bit-for-bit on every CPU.
    """
    pts = np.column_stack((dx, dy, dz)).astype(np.float64)
    mean = pts.mean(axis=0)
    centered = pts - mean
    cov = (centered.T @ centered) / max(len(pts), 1)
    _, eigvecs = np.linalg.eigh(cov)
    normal = eigvecs[:, 0]  # smallest variance eigenvector

    dom_axis = int(np.argmax(np.abs(normal)))
    axes = [0, 1, 2]
    axes.remove(dom_axis)
    u_ax, v_ax = axes[0], axes[1]

    nw = float(normal[dom_axis])
    if abs(nw) < 1e-9:
        return dom_axis, 0, 0, int(round(mean[dom_axis])) << _PLANE_SHIFT

    a_float = -float(normal[u_ax]) / nw
    b_float = -float(normal[v_ax]) / nw

    # Clamp slopes to avoid int64 overflow during (a_fp * u + b_fp * v)
    a_float = max(-1024.0, min(1024.0, a_float))
    b_float = max(-1024.0, min(1024.0, b_float))

    a_fp = int(round(a_float * _PLANE_SCALE))
    b_fp = int(round(b_float * _PLANE_SCALE))

    cols = (dx, dy, dz)
    u, v, w = cols[u_ax], cols[v_ax], cols[dom_axis]
    # Optimal integer intercept minimizing mean residual
    lin = a_fp * u + b_fp * v
    c_fp = int(np.median((w << _PLANE_SHIFT) - lin))
    return dom_axis, a_fp, b_fp, c_fp


def _encode_block_mode1(
    qx: np.ndarray,
    qy: np.ndarray,
    qz: np.ndarray,
    cctx: zstd.ZstdCompressor,
) -> bytes:
    """Mode 1: PCA Surface Plane Predictor + exact integer residual + byte-plane transpose + Zstd."""
    n = int(qx.shape[0])
    x0, y0, z0 = int(qx.min()), int(qy.min()), int(qz.min())
    dx = qx - x0
    dy = qy - y0
    dz = qz - z0

    dom_axis, a_fp, b_fp, c_fp = _fit_integer_plane(dx, dy, dz)
    axes = [0, 1, 2]
    axes.remove(dom_axis)
    u_ax, v_ax = axes[0], axes[1]
    cols = (dx, dy, dz)
    u, v, w = cols[u_ax], cols[v_ax], cols[dom_axis]

    # Exact integer plane prediction & residual (bit-exact across all CPUs)
    w_pred = (a_fp * u + b_fp * v + c_fp) >> _PLANE_SHIFT
    r_w = w - w_pred
    r_w_zz = _zigzag_encode_np(r_w)

    # First (u0, v0) stored in header; remaining (du, dv) zigzag-delta encoded in Morton order
    u0, v0 = int(u[0]), int(v[0])
    if n > 1:
        du_zz = _zigzag_encode_np(np.diff(u))
        dv_zz = _zigzag_encode_np(np.diff(v))
    else:
        du_zz = np.empty(0, dtype=np.uint64)
        dv_zz = np.empty(0, dtype=np.uint64)

    wu, bu = _pack_transposed_uint(du_zz)
    wv, bv = _pack_transposed_uint(dv_zz)
    wr, br = _pack_transposed_uint(r_w_zz)

    raw = bu + bv + br
    comp = cctx.compress(raw) if raw else b""

    # Header: mode(B) dom_axis(B) wu(B) wv(B) wr(B) pad(3x)
    #         x0(Q) y0(Q) z0(Q) u0(Q) v0(Q) a_fp(i) b_fp(i) c_fp(q) raw_len(I) comp_len(I)
    hdr = struct.pack(
        ">BBBBB3x5QiiqII",
        MODE_PCA_PLANE_RESIDUAL,
        dom_axis,
        wu,
        wv,
        wr,
        x0,
        y0,
        z0,
        u0,
        v0,
        a_fp,
        b_fp,
        c_fp,
        len(raw),
        len(comp),
    )
    return hdr + comp


def _decode_block_mode1(
    mv: memoryview, offset: int, n: int, dctx: zstd.ZstdDecompressor
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int]:
    (
        mode,
        dom_axis,
        wu,
        wv,
        wr,
        x0,
        y0,
        z0,
        u0,
        v0,
        a_fp,
        b_fp,
        c_fp,
        raw_len,
        comp_len,
    ) = struct.unpack_from(">BBBBB3x5QiiqII", mv, offset)
    assert mode == MODE_PCA_PLANE_RESIDUAL
    pos = offset + struct.calcsize(">BBBBB3x5QiiqII")

    raw = dctx.decompress(bytes(mv[pos : pos + comp_len]), max_output_size=raw_len + 64) if comp_len else b""
    pos += comp_len
    if len(raw) != raw_len:
        raise TileCodecError("DECOMPRESSED_LEN_MISMATCH", f"Mode 1 expected {raw_len}, got {len(raw)}")

    rmv = memoryview(raw)
    du_zz, rpos = _unpack_transposed_uint(rmv, 0, max(n - 1, 0), wu)
    dv_zz, rpos = _unpack_transposed_uint(rmv, rpos, max(n - 1, 0), wv)
    r_w_zz, rpos = _unpack_transposed_uint(rmv, rpos, n, wr)

    u = np.empty(n, dtype=np.int64)
    v = np.empty(n, dtype=np.int64)
    u[0] = u0
    v[0] = v0
    if n > 1:
        u[1:] = u0 + np.cumsum(_zigzag_decode_np(du_zz), dtype=np.int64)
        v[1:] = v0 + np.cumsum(_zigzag_decode_np(dv_zz), dtype=np.int64)

    r_w = _zigzag_decode_np(r_w_zz)
    w = ((a_fp * u + b_fp * v + c_fp) >> _PLANE_SHIFT) + r_w

    axes = [0, 1, 2]
    axes.remove(dom_axis)
    out = [None, None, None]
    out[axes[0]] = u
    out[axes[1]] = v
    out[dom_axis] = w
    dx, dy, dz = out[0], out[1], out[2]
    assert dx is not None and dy is not None and dz is not None
    return dx + x0, dy + y0, dz + z0, pos


# ---------------------------------------------------------------------------
# TB9C-BASE Encode / Decode
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class EncodedTb9cTile:
    data: bytes
    tile_sha256: bytes
    points_sha256: bytes
    point_count: int
    raw_binary_bytes: int
    compressed_bytes: int
    quant_step: int
    mode0_blocks: int
    mode1_blocks: int
    bbox: tuple[int, int, int, int, int, int]

    @property
    def bytes_per_point(self) -> float:
        return self.compressed_bytes / self.point_count

    @property
    def bits_per_point(self) -> float:
        return self.bytes_per_point * 8.0

    @property
    def compression_ratio_vs_raw_binary(self) -> float:
        return self.raw_binary_bytes / self.compressed_bytes


def _quantize_class_b(
    canon: CanonicalTileArrays, quant_step: int
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, int, int]:
    """Quantize coordinates onto the global ECEF grid at quant_step (phase-invariant across scans)."""
    if quant_step <= 1:
        x0, y0, z0 = int(canon.qx.min()), int(canon.qy.min()), int(canon.qz.min())
        return canon.qx, canon.qy, canon.qz, x0, y0, z0
    half = quant_step // 2
    gqx = (canon.qx + half) // quant_step
    gqy = (canon.qy + half) // quant_step
    gqz = (canon.qz + half) // quant_step
    gx0, gy0, gz0 = int(gqx.min()), int(gqy.min()), int(gqz.min())
    # Origin stored in header is exact global grid multiple (gx0 * quant_step)
    return gqx - gx0, gqy - gy0, gqz - gz0, gx0 * quant_step, gy0 * quant_step, gz0 * quant_step


def encode_tb9c_base(
    batch: SpatialTileBatch | CanonicalTileArrays,
    *,
    zstd_level: int = 3,
    block_size: int = DEFAULT_BLOCK_SIZE,
    quant_step: int = 1,
    force_mode: int | None = None,
) -> EncodedTb9cTile:
    """Encode a 3D tile using TB9C-BASE adaptive spatial compression.

    - quant_step=1 -> Class A (100% bit-exact 0.1 mm lossless).
    - quant_step=100 -> Class B (1 cm bounded-error, max error <= 5 mm).
    - quant_step=500 -> Class B (5 cm bounded-error, max error <= 2.5 cm).
    - force_mode=None -> adaptive per-block selection (min of Mode 0 and Mode 1).
    """
    if quant_step < 1:
        raise TileCodecError("INVALID_QUANT_STEP", "quant_step must be >= 1")
    canon = canonicalize_batch(batch)
    n = len(canon)

    has_int = canon.intensity is not None
    has_cls = canon.classification is not None
    has_ts = canon.timestamp_us is not None
    flags = (
        (FLAG_HAS_INTENSITY if has_int else 0)
        | (FLAG_HAS_CLASSIFICATION if has_cls else 0)
        | (FLAG_HAS_TIMESTAMP if has_ts else 0)
    )

    cctx = zstd.ZstdCompressor(level=zstd_level)

    # For Class B (quant_step > 1), work in scaled integer coordinates relative to tile min
    min_qx, max_qx = int(canon.qx.min()), int(canon.qx.max())
    min_qy, max_qy = int(canon.qy.min()), int(canon.qy.max())
    min_qz, max_qz = int(canon.qz.min()), int(canon.qz.max())

    if quant_step == 1:
        work_qx, work_qy, work_qz = canon.qx, canon.qy, canon.qz
        work_m_hi, work_m_lo = canon.m_hi, canon.m_lo
        pts_sha = canon.points_sha256()
    else:
        work_qx, work_qy, work_qz, min_qx, min_qy, min_qz = _quantize_class_b(canon, quant_step)
        work_m_hi, work_m_lo = morton_114_split_np(work_qx, work_qy, work_qz)
        # Re-sort in scaled Morton order (with attribute tie-breakers for deterministic set-diff)
        keys_b: list[np.ndarray] = []
        if canon.intensity is not None:
            keys_b.append(canon.intensity)
        if canon.classification is not None:
            keys_b.append(canon.classification)
        if canon.timestamp_us is not None:
            keys_b.append(canon.timestamp_us)
        keys_b.append(work_m_lo)
        keys_b.append(work_m_hi)
        order = np.lexsort(tuple(keys_b))
        work_qx = work_qx[order]
        work_qy = work_qy[order]
        work_qz = work_qz[order]
        work_m_hi = work_m_hi[order]
        work_m_lo = work_m_lo[order]
        rec_qx = min_qx + work_qx * quant_step
        rec_qy = min_qy + work_qy * quant_step
        rec_qz = min_qz + work_qz * quant_step
        rec_m_hi, rec_m_lo = morton_114_split_np(rec_qx, rec_qy, rec_qz)
        # Compute canonical hash of the reconstructed Class B points
        rec_canon = CanonicalTileArrays(
            qx=rec_qx,
            qy=rec_qy,
            qz=rec_qz,
            m_hi=rec_m_hi,
            m_lo=rec_m_lo,
            intensity=canon.intensity[order] if canon.intensity is not None else None,
            classification=canon.classification[order] if canon.classification is not None else None,
            timestamp_us=canon.timestamp_us[order] if canon.timestamp_us is not None else None,
        )
        pts_sha = rec_canon.points_sha256()
        canon = CanonicalTileArrays(
            qx=canon.qx[order],
            qy=canon.qy[order],
            qz=canon.qz[order],
            m_hi=canon.m_hi[order],
            m_lo=canon.m_lo[order],
            intensity=canon.intensity[order] if canon.intensity is not None else None,
            classification=canon.classification[order] if canon.classification is not None else None,
            timestamp_us=canon.timestamp_us[order] if canon.timestamp_us is not None else None,
        )

    blocks_out: list[bytes] = []
    mode0_blocks = 0
    mode1_blocks = 0

    for start in range(0, n, block_size):
        end = min(start + block_size, n)
        b_m_hi = work_m_hi[start:end]
        b_m_lo = work_m_lo[start:end]
        b_qx = work_qx[start:end]
        b_qy = work_qy[start:end]
        b_qz = work_qz[start:end]

        if force_mode == MODE_MORTON_TRANSPOSE:
            chosen = _encode_block_mode0(b_m_hi, b_m_lo, cctx)
            mode0_blocks += 1
        elif force_mode == MODE_PCA_PLANE_RESIDUAL:
            chosen = _encode_block_mode1(b_qx, b_qy, b_qz, cctx)
            mode1_blocks += 1
        else:
            cand0 = _encode_block_mode0(b_m_hi, b_m_lo, cctx)
            cand1 = _encode_block_mode1(b_qx, b_qy, b_qz, cctx)
            if len(cand1) < len(cand0):
                chosen = cand1
                mode1_blocks += 1
            else:
                chosen = cand0
                mode0_blocks += 1
        blocks_out.append(chosen)

    # Columnar attribute streams with byte-plane transpose + Zstd
    attr_chunks: list[bytes] = []
    if has_int:
        assert canon.intensity is not None
        i_arr = canon.intensity.astype(np.int64)
        i0 = int(i_arr[0])
        di_zz = _zigzag_encode_np(np.diff(i_arr)) if n > 1 else np.empty(0, dtype=np.uint64)
        wi, bi = _pack_transposed_uint(di_zz)
        ci = cctx.compress(bi) if bi else b""
        attr_chunks.append(struct.pack(">HBII", i0, wi, len(bi), len(ci)) + ci)

    if has_cls:
        assert canon.classification is not None
        raw_cls = canon.classification.astype("<u1", copy=False).tobytes()
        cc = cctx.compress(raw_cls)
        attr_chunks.append(struct.pack(">II", len(raw_cls), len(cc)) + cc)

    if has_ts:
        assert canon.timestamp_us is not None
        t_arr = canon.timestamp_us
        t0 = int(t_arr[0])
        dt_zz = _zigzag_encode_np(np.diff(t_arr)) if n > 1 else np.empty(0, dtype=np.uint64)
        wt, bt = _pack_transposed_uint(dt_zz)
        ct = cctx.compress(bt) if bt else b""
        attr_chunks.append(struct.pack(">qBII", t0, wt, len(bt), len(ct)) + ct)

    payload = b"".join(blocks_out) + b"".join(attr_chunks)
    header = _BASE_HEADER.pack(
        TB9C_BASE_MAGIC,
        TB9C_VERSION,
        zstd_level,
        flags,
        n,
        block_size,
        quant_step,
        min_qx,
        min_qy,
        min_qz,
        max_qx,
        max_qy,
        max_qz,
        pts_sha,
        len(payload),
    )
    tile_bytes = header + payload
    tile_sha256 = hashlib.sha256(tile_bytes).digest()

    return EncodedTb9cTile(
        data=tile_bytes,
        tile_sha256=tile_sha256,
        points_sha256=pts_sha,
        point_count=n,
        raw_binary_bytes=canon.raw_binary_bytes(),
        compressed_bytes=len(tile_bytes),
        quant_step=quant_step,
        mode0_blocks=mode0_blocks,
        mode1_blocks=mode1_blocks,
        bbox=(min_qx, min_qy, min_qz, max_qx, max_qy, max_qz),
    )


def decode_tb9c_base_arrays(tile_bytes: bytes) -> tuple[CanonicalTileArrays, dict[str, object]]:
    """Decode a TB9C-BASE tile directly into CanonicalTileArrays and verify SHA-256."""
    if len(tile_bytes) < TB9C_BASE_HEADER_BYTES:
        raise TileCodecError("TRUNCATED_TILE", "Tile shorter than 104-byte TB9C header")

    (
        magic,
        ver,
        zstd_level,
        flags,
        n,
        block_size,
        quant_step,
        min_qx,
        min_qy,
        min_qz,
        max_qx,
        max_qy,
        max_qz,
        expected_pts_sha,
        payload_len,
    ) = _BASE_HEADER.unpack_from(tile_bytes, 0)

    if magic != TB9C_BASE_MAGIC:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB9C, got {magic!r}")
    if ver != TB9C_VERSION:
        raise TileCodecError("UNSUPPORTED_VERSION", f"Unsupported TB9C version {ver}")
    if len(tile_bytes) != TB9C_BASE_HEADER_BYTES + payload_len:
        raise TileCodecError("LENGTH_MISMATCH", "Tile byte length mismatch")

    mv = memoryview(tile_bytes)
    pos = TB9C_BASE_HEADER_BYTES
    dctx = zstd.ZstdDecompressor()

    qx = np.empty(n, dtype=np.int64)
    qy = np.empty(n, dtype=np.int64)
    qz = np.empty(n, dtype=np.int64)
    mode0_cnt = 0
    mode1_cnt = 0

    for start in range(0, n, block_size):
        end = min(start + block_size, n)
        blk_n = end - start
        mode = mv[pos]
        if mode == MODE_MORTON_TRANSPOSE:
            bx, by, bz, pos = _decode_block_mode0(mv, pos, blk_n, dctx)
            mode0_cnt += 1
        elif mode == MODE_PCA_PLANE_RESIDUAL:
            bx, by, bz, pos = _decode_block_mode1(mv, pos, blk_n, dctx)
            mode1_cnt += 1
        else:
            raise TileCodecError("INVALID_BLOCK_MODE", f"Unknown block mode {mode}")
        qx[start:end] = bx
        qy[start:end] = by
        qz[start:end] = bz

    if quant_step > 1:
        qx = min_qx + qx * quant_step
        qy = min_qy + qy * quant_step
        qz = min_qz + qz * quant_step

    intensity: np.ndarray | None = None
    classification: np.ndarray | None = None
    timestamp_us: np.ndarray | None = None

    if flags & FLAG_HAS_INTENSITY:
        i0, wi, raw_len, comp_len = struct.unpack_from(">HBII", mv, pos)
        pos += 11
        raw = dctx.decompress(bytes(mv[pos : pos + comp_len]), max_output_size=raw_len + 64) if comp_len else b""
        pos += comp_len
        di_zz, _ = _unpack_transposed_uint(memoryview(raw), 0, max(n - 1, 0), wi)
        i_arr = np.empty(n, dtype=np.int64)
        i_arr[0] = i0
        if n > 1:
            i_arr[1:] = i0 + np.cumsum(_zigzag_decode_np(di_zz), dtype=np.int64)
        intensity = i_arr.astype(np.uint16)

    if flags & FLAG_HAS_CLASSIFICATION:
        raw_len, comp_len = struct.unpack_from(">II", mv, pos)
        pos += 8
        raw = dctx.decompress(bytes(mv[pos : pos + comp_len]), max_output_size=raw_len + 64)
        pos += comp_len
        classification = np.frombuffer(raw, dtype=np.uint8).copy()

    if flags & FLAG_HAS_TIMESTAMP:
        t0, wt, raw_len, comp_len = struct.unpack_from(">qBII", mv, pos)
        pos += 17
        raw = dctx.decompress(bytes(mv[pos : pos + comp_len]), max_output_size=raw_len + 64) if comp_len else b""
        pos += comp_len
        dt_zz, _ = _unpack_transposed_uint(memoryview(raw), 0, max(n - 1, 0), wt)
        t_arr = np.empty(n, dtype=np.int64)
        t_arr[0] = t0
        if n > 1:
            t_arr[1:] = t0 + np.cumsum(_zigzag_decode_np(dt_zz), dtype=np.int64)
        timestamp_us = t_arr

    if pos != len(tile_bytes):
        raise TileCodecError("TRAILING_BYTES", f"Unconsumed {len(tile_bytes) - pos} bytes in TB9C tile")

    m_hi, m_lo = morton_114_split_np(qx, qy, qz)
    arrays = CanonicalTileArrays(
        qx=qx,
        qy=qy,
        qz=qz,
        m_hi=m_hi,
        m_lo=m_lo,
        intensity=intensity,
        classification=classification,
        timestamp_us=timestamp_us,
    )
    actual_sha = arrays.points_sha256()
    if actual_sha != expected_pts_sha:
        raise TileCodecError("POINTS_SHA256_MISMATCH", "Reconstructed TB9C points failed SHA-256 verification")

    meta: dict[str, object] = {
        "version": ver,
        "zstd_level": zstd_level,
        "point_count": n,
        "block_size": block_size,
        "quant_step": quant_step,
        "mode0_blocks": mode0_cnt,
        "mode1_blocks": mode1_cnt,
        "bbox": (min_qx, min_qy, min_qz, max_qx, max_qy, max_qz),
        "points_sha256": expected_pts_sha,
        "tile_sha256": hashlib.sha256(tile_bytes).digest(),
    }
    return arrays, meta


def decode_tb9c_base(tile_bytes: bytes) -> tuple[SpatialTileBatch, dict[str, object]]:
    """Decode a TB9C-BASE tile to a SpatialTileBatch."""
    arrays, meta = decode_tb9c_base_arrays(tile_bytes)
    return arrays.to_batch(), meta


# ---------------------------------------------------------------------------
# TB9C-DELTA: 4D Temporal Content-Addressed Tile-DAG
# ---------------------------------------------------------------------------

def _sort_canonical_arrays(arrays: CanonicalTileArrays) -> CanonicalTileArrays:
    """Sort CanonicalTileArrays into global 114-bit Morton canonical order."""
    keys: list[np.ndarray] = []
    if arrays.intensity is not None:
        keys.append(arrays.intensity)
    if arrays.classification is not None:
        keys.append(arrays.classification)
    if arrays.timestamp_us is not None:
        keys.append(arrays.timestamp_us)
    keys.append(arrays.m_lo)
    keys.append(arrays.m_hi)
    order = np.lexsort(tuple(keys))
    return CanonicalTileArrays(
        qx=arrays.qx[order],
        qy=arrays.qy[order],
        qz=arrays.qz[order],
        m_hi=arrays.m_hi[order],
        m_lo=arrays.m_lo[order],
        intensity=arrays.intensity[order] if arrays.intensity is not None else None,
        classification=arrays.classification[order] if arrays.classification is not None else None,
        timestamp_us=arrays.timestamp_us[order] if arrays.timestamp_us is not None else None,
    )


def _structured_point_keys(arrays: CanonicalTileArrays) -> np.ndarray:
    """Build a 1D structured NumPy array of canonical point rows for fast vectorized set-diff."""
    fields = [("m_hi", "<u8"), ("m_lo", "<u8")]
    if arrays.timestamp_us is not None:
        fields.append(("ts", "<i8"))
    if arrays.classification is not None:
        fields.append(("cls", "<u1"))
    if arrays.intensity is not None:
        fields.append(("int", "<u2"))
    dt = np.dtype(fields)
    out = np.empty(len(arrays), dtype=dt)
    out["m_hi"] = arrays.m_hi
    out["m_lo"] = arrays.m_lo
    if arrays.timestamp_us is not None:
        out["ts"] = arrays.timestamp_us
    if arrays.classification is not None:
        out["cls"] = arrays.classification
    if arrays.intensity is not None:
        out["int"] = arrays.intensity
    return out


def _compute_sorted_set_diff(
    parent: CanonicalTileArrays,
    current: CanonicalTileArrays,
) -> tuple[np.ndarray, CanonicalTileArrays]:
    """Compute exact (removed_parent_indices, added_current_arrays) between two sorted tiles.

    Handles duplicate keys safely via two-pointer merge on structured keys, or
    fast vectorized searchsorted when keys are unique (common case for 0.1 mm LiDAR).
    """
    pk = _structured_point_keys(parent)
    ck = _structured_point_keys(current)
    np_len = len(pk)
    nc_len = len(ck)

    # Fast vectorized path when keys are strictly increasing (unique)
    p_unique = np_len <= 1 or bool(np.all(pk[1:] != pk[:-1]))
    c_unique = nc_len <= 1 or bool(np.all(ck[1:] != ck[:-1]))

    if p_unique and c_unique:
        idx_in_c = np.searchsorted(ck, pk)
        in_c = (idx_in_c < nc_len)
        matched_p = np.zeros(np_len, dtype=bool)
        if np.any(in_c):
            valid_idx = np.nonzero(in_c)[0]
            matched_p[valid_idx] = (ck[idx_in_c[valid_idx]] == pk[valid_idx])
        removed_idx = np.nonzero(~matched_p)[0].astype(np.uint32)

        idx_in_p = np.searchsorted(pk, ck)
        in_p = (idx_in_p < np_len)
        matched_c = np.zeros(nc_len, dtype=bool)
        if np.any(in_p):
            valid_idx = np.nonzero(in_p)[0]
            matched_c[valid_idx] = (pk[idx_in_p[valid_idx]] == ck[valid_idx])
        added_mask = ~matched_c
    else:
        # Exact multiset two-pointer diff fallback for duplicate points
        removed_list: list[int] = []
        added_list: list[int] = []
        i = 0
        j = 0
        while i < np_len and j < nc_len:
            if pk[i] == ck[j]:
                i += 1
                j += 1
            elif pk[i] < ck[j]:
                removed_list.append(i)
                i += 1
            else:
                added_list.append(j)
                j += 1
        while i < np_len:
            removed_list.append(i)
            i += 1
        while j < nc_len:
            added_list.append(j)
            j += 1
        removed_idx = np.array(removed_list, dtype=np.uint32)
        added_mask = np.zeros(nc_len, dtype=bool)
        if added_list:
            added_mask[added_list] = True

    added = CanonicalTileArrays(
        qx=current.qx[added_mask],
        qy=current.qy[added_mask],
        qz=current.qz[added_mask],
        m_hi=current.m_hi[added_mask],
        m_lo=current.m_lo[added_mask],
        intensity=current.intensity[added_mask] if current.intensity is not None else None,
        classification=current.classification[added_mask] if current.classification is not None else None,
        timestamp_us=current.timestamp_us[added_mask] if current.timestamp_us is not None else None,
    )
    return removed_idx, added


def _encode_delta_payload(
    *,
    parent_hash: bytes,
    base_hash: bytes,
    depth: int,
    quant_step: int,
    points_sha256: bytes,
    removed_idx: np.ndarray,
    added_arrays: CanonicalTileArrays,
    zstd_level: int = 3,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> bytes:
    """Serialize a TB9C-DELTA tile."""
    cctx = zstd.ZstdCompressor(level=zstd_level)
    rem_n = int(removed_idx.shape[0])
    if rem_n > 0:
        # Delta-encode sorted uint32 removed indices + byte-plane transpose + Zstd
        r_i64 = removed_idx.astype(np.uint64)
        deltas = np.empty(rem_n, dtype=np.uint64)
        deltas[0] = r_i64[0]
        if rem_n > 1:
            deltas[1:] = r_i64[1:] - r_i64[:-1]
        w_r, b_r = _pack_transposed_uint(deltas)
        rem_raw = struct.pack(">BI", w_r, len(b_r)) + b_r
        rem_comp = cctx.compress(rem_raw)
    else:
        rem_comp = b""

    if len(added_arrays) > 0:
        added_enc = encode_tb9c_base(
            added_arrays,
            zstd_level=zstd_level,
            block_size=block_size,
            quant_step=quant_step,
        )
        added_bytes = added_enc.data
    else:
        added_bytes = b""

    flags = (
        (FLAG_HAS_INTENSITY if added_arrays.intensity is not None else 0)
        | (FLAG_HAS_CLASSIFICATION if added_arrays.classification is not None else 0)
        | (FLAG_HAS_TIMESTAMP if added_arrays.timestamp_us is not None else 0)
    )
    hdr = _DELTA_HEADER.pack(
        TB9C_DELTA_MAGIC,
        TB9C_VERSION,
        depth,
        flags,
        quant_step,
        parent_hash,
        base_hash,
        points_sha256,
        rem_n,
        len(rem_comp),
        len(added_bytes),
    )
    return hdr + rem_comp + added_bytes


def _apply_delta(
    parent: CanonicalTileArrays, delta_bytes: bytes, *, verify_sha: bool = True
) -> tuple[CanonicalTileArrays, dict[str, object]]:
    """Apply a TB9C-DELTA tile onto its decoded parent CanonicalTileArrays."""
    if len(delta_bytes) < TB9C_DELTA_HEADER_BYTES:
        raise TileCodecError("TRUNCATED_DELTA", "Delta tile shorter than 120-byte header")

    (
        magic,
        ver,
        depth,
        flags,
        quant_step,
        parent_hash,
        base_hash,
        expected_pts_sha,
        rem_n,
        rem_comp_len,
        added_len,
    ) = _DELTA_HEADER.unpack_from(delta_bytes, 0)

    if magic != TB9C_DELTA_MAGIC:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB9D, got {magic!r}")
    if ver != TB9C_VERSION:
        raise TileCodecError("UNSUPPORTED_VERSION", f"Unsupported TB9D version {ver}")
    if len(delta_bytes) != TB9C_DELTA_HEADER_BYTES + rem_comp_len + added_len:
        raise TileCodecError("LENGTH_MISMATCH", "Delta byte length mismatch")

    pos = TB9C_DELTA_HEADER_BYTES
    dctx = zstd.ZstdDecompressor()

    # 1. Remove deleted parent indices
    if rem_n > 0:
        rem_raw = dctx.decompress(delta_bytes[pos : pos + rem_comp_len])
        w_r, b_len = struct.unpack_from(">BI", rem_raw, 0)
        deltas, _ = _unpack_transposed_uint(memoryview(rem_raw), 5, rem_n, w_r)
        removed_idx = np.cumsum(deltas, dtype=np.uint64).astype(np.int64)
        keep_mask = np.ones(len(parent), dtype=bool)
        keep_mask[removed_idx] = False
    else:
        keep_mask = np.ones(len(parent), dtype=bool)
    pos += rem_comp_len

    surv_qx = parent.qx[keep_mask]
    surv_qy = parent.qy[keep_mask]
    surv_qz = parent.qz[keep_mask]
    surv_m_hi = parent.m_hi[keep_mask]
    surv_m_lo = parent.m_lo[keep_mask]
    surv_int = parent.intensity[keep_mask] if parent.intensity is not None else None
    surv_cls = parent.classification[keep_mask] if parent.classification is not None else None
    surv_ts = parent.timestamp_us[keep_mask] if parent.timestamp_us is not None else None

    # 2. Merge added points in canonical Morton order
    if added_len > 0:
        added_arrays, _ = decode_tb9c_base_arrays(delta_bytes[pos : pos + added_len])
        qx = np.concatenate((surv_qx, added_arrays.qx))
        qy = np.concatenate((surv_qy, added_arrays.qy))
        qz = np.concatenate((surv_qz, added_arrays.qz))
        m_hi = np.concatenate((surv_m_hi, added_arrays.m_hi))
        m_lo = np.concatenate((surv_m_lo, added_arrays.m_lo))
        intensity = (
            np.concatenate((surv_int, added_arrays.intensity))
            if surv_int is not None and added_arrays.intensity is not None
            else surv_int
        )
        classification = (
            np.concatenate((surv_cls, added_arrays.classification))
            if surv_cls is not None and added_arrays.classification is not None
            else surv_cls
        )
        timestamp_us = (
            np.concatenate((surv_ts, added_arrays.timestamp_us))
            if surv_ts is not None and added_arrays.timestamp_us is not None
            else surv_ts
        )

        # Re-sort combined array into canonical Morton order
        keys: list[np.ndarray] = []
        if intensity is not None:
            keys.append(intensity)
        if classification is not None:
            keys.append(classification)
        if timestamp_us is not None:
            keys.append(timestamp_us)
        keys.append(m_lo)
        keys.append(m_hi)
        order = np.lexsort(tuple(keys))
        result = CanonicalTileArrays(
            qx=qx[order],
            qy=qy[order],
            qz=qz[order],
            m_hi=m_hi[order],
            m_lo=m_lo[order],
            intensity=intensity[order] if intensity is not None else None,
            classification=classification[order] if classification is not None else None,
            timestamp_us=timestamp_us[order] if timestamp_us is not None else None,
        )
    else:
        result = CanonicalTileArrays(
            qx=surv_qx,
            qy=surv_qy,
            qz=surv_qz,
            m_hi=surv_m_hi,
            m_lo=surv_m_lo,
            intensity=surv_int,
            classification=surv_cls,
            timestamp_us=surv_ts,
        )

    if verify_sha and result.points_sha256() != expected_pts_sha:
        raise TileCodecError("DELTA_SHA256_MISMATCH", "Reconstructed TB9C-DELTA failed SHA-256 verification")

    meta: dict[str, object] = {
        "depth": depth,
        "parent_hash": parent_hash,
        "base_hash": base_hash,
        "removed_count": rem_n,
        "added_len": added_len,
        "points_sha256": expected_pts_sha,
    }
    return result, meta


@dataclass(frozen=True, slots=True)
class TileDagEntry:
    tile_id: str
    kind: Literal["BASE", "DELTA", "REF"]
    tile_hash: bytes            # 32-byte SHA-256 content address in store
    points_sha256: bytes        # 32-byte SHA-256 of canonical reconstructed points
    depth: int                  # 0 for BASE, 1..MAX_DELTA_DEPTH for DELTA
    new_payload_bytes: int      # 0 for REF (unchanged tile!)
    base_bytes_if_keyframe: int # size of BASE encoding (for accounting)
    point_count: int
    raw_binary_bytes: int


@dataclass
class TileDagStore:
    """Content-addressed 4D temporal tile DAG store (in-memory / pluggable object store)."""
    max_delta_depth: int = MAX_DELTA_DEPTH
    delta_keyframe_ratio: float = DELTA_KEYFRAME_RATIO
    zstd_level: int = 3
    block_size: int = DEFAULT_BLOCK_SIZE

    # Content-addressed blobs: tile_hash (32B) -> raw TB9C-BASE or TB9C-DELTA bytes
    objects: dict[bytes, bytes] = field(default_factory=dict)
    # Metadata per tile_hash: (kind, depth, parent_hash, base_hash, points_sha256, quant_step)
    node_meta: dict[bytes, dict[str, object]] = field(default_factory=dict)
    # Scan manifests: scan_id -> {tile_id: TileDagEntry}
    manifests: dict[int, dict[str, TileDagEntry]] = field(default_factory=dict)
    # Latest committed head per tile_id: tile_id -> (tile_hash, decoded_arrays_cache)
    _heads: dict[str, tuple[bytes, CanonicalTileArrays]] = field(default_factory=dict)

    @property
    def total_physical_bytes(self) -> int:
        """Total deduplicated physical bytes stored in the content-addressed object store."""
        return sum(len(v) for v in self.objects.values())

    @property
    def manifest_overhead_bytes(self) -> int:
        """Compact manifest metadata (32B tile_hash + 8B tile_id ref per tile per scan)."""
        return sum(len(m) * 40 for m in self.manifests.values())

    def ingest_tile(
        self,
        *,
        scan_id: int,
        tile_id: str,
        batch: SpatialTileBatch | CanonicalTileArrays,
        quant_step: int = 1,
    ) -> TileDagEntry:
        """Ingest one spatial tile for scan_id into the 4D content-addressed DAG."""
        canon = canonicalize_batch(batch)
        raw_bin = canon.raw_binary_bytes()

        # For Class B (quant_step > 1), normalize points onto the Class B grid so
        # unchanged-tile detection and deltas operate on exact Class B canonical truth.
        if quant_step > 1:
            base_enc = encode_tb9c_base(
                canon,
                zstd_level=self.zstd_level,
                block_size=self.block_size,
                quant_step=quant_step,
            )
            dec_b, _ = decode_tb9c_base_arrays(base_enc.data)
            target_arrays = _sort_canonical_arrays(dec_b)
        else:
            base_enc = None
            target_arrays = canon

        target_pts_sha = target_arrays.points_sha256()
        head = self._heads.get(tile_id)

        # Case 1: Unchanged tile -> 0 payload bytes (32-byte content-hash pointer!)
        if head is not None:
            parent_hash, parent_arrays = head
            p_meta = self.node_meta[parent_hash]
            if p_meta["points_sha256"] == target_pts_sha:
                entry = TileDagEntry(
                    tile_id=tile_id,
                    kind="REF",
                    tile_hash=parent_hash,
                    points_sha256=target_pts_sha,
                    depth=int(p_meta["depth"]),  # type: ignore[arg-type]
                    new_payload_bytes=0,
                    base_bytes_if_keyframe=0,
                    point_count=len(target_arrays),
                    raw_binary_bytes=raw_bin,
                )
                self.manifests.setdefault(scan_id, {})[tile_id] = entry
                return entry

        # Compute fresh TB9C-BASE candidate (needed for 50% threshold check or keyframe)
        if base_enc is None:
            base_enc = encode_tb9c_base(
                target_arrays,
                zstd_level=self.zstd_level,
                block_size=self.block_size,
                quant_step=1,
            )

        # Case 2: Try TB9C-DELTA if parent exists and hop depth < max_delta_depth
        if head is not None:
            parent_hash, parent_arrays = head
            p_meta = self.node_meta[parent_hash]
            parent_depth = int(p_meta["depth"])  # type: ignore[arg-type]
            if parent_depth < self.max_delta_depth:
                removed_idx, added_arrays = _compute_sorted_set_diff(parent_arrays, target_arrays)
                base_hash = bytes(p_meta["base_hash"])  # type: ignore[arg-type]
                delta_bytes = _encode_delta_payload(
                    parent_hash=parent_hash,
                    base_hash=base_hash,
                    depth=parent_depth + 1,
                    quant_step=quant_step,
                    points_sha256=target_pts_sha,
                    removed_idx=removed_idx,
                    added_arrays=added_arrays,
                    zstd_level=self.zstd_level,
                    block_size=self.block_size,
                )
                # Guardrail: only store DELTA if <= 50% of fresh BASE keyframe size
                if len(delta_bytes) <= self.delta_keyframe_ratio * base_enc.compressed_bytes:
                    delta_hash = hashlib.sha256(delta_bytes).digest()
                    new_bytes = 0 if delta_hash in self.objects else len(delta_bytes)
                    self.objects[delta_hash] = delta_bytes
                    self.node_meta[delta_hash] = {
                        "kind": "DELTA",
                        "depth": parent_depth + 1,
                        "parent_hash": parent_hash,
                        "base_hash": base_hash,
                        "points_sha256": target_pts_sha,
                        "quant_step": quant_step,
                    }
                    self._heads[tile_id] = (delta_hash, target_arrays)
                    entry = TileDagEntry(
                        tile_id=tile_id,
                        kind="DELTA",
                        tile_hash=delta_hash,
                        points_sha256=target_pts_sha,
                        depth=parent_depth + 1,
                        new_payload_bytes=new_bytes,
                        base_bytes_if_keyframe=base_enc.compressed_bytes,
                        point_count=len(target_arrays),
                        raw_binary_bytes=raw_bin,
                    )
                    self.manifests.setdefault(scan_id, {})[tile_id] = entry
                    return entry

        # Case 3: Fresh TB9C-BASE Keyframe (first scan, depth cap reached, or delta > 50% base)
        base_hash = base_enc.tile_sha256
        new_bytes = 0 if base_hash in self.objects else base_enc.compressed_bytes
        self.objects[base_hash] = base_enc.data
        self.node_meta[base_hash] = {
            "kind": "BASE",
            "depth": 0,
            "parent_hash": bytes(32),
            "base_hash": base_hash,
            "points_sha256": target_pts_sha,
            "quant_step": quant_step,
        }
        self._heads[tile_id] = (base_hash, target_arrays)
        entry = TileDagEntry(
            tile_id=tile_id,
            kind="BASE",
            tile_hash=base_hash,
            points_sha256=target_pts_sha,
            depth=0,
            new_payload_bytes=new_bytes,
            base_bytes_if_keyframe=base_enc.compressed_bytes,
            point_count=len(target_arrays),
            raw_binary_bytes=raw_bin,
        )
        self.manifests.setdefault(scan_id, {})[tile_id] = entry
        return entry

    def reconstruct_tile(
        self, *, scan_id: int, tile_id: str
    ) -> tuple[CanonicalTileArrays, int]:
        """Random-access reconstruct tile_id at any historical scan_id.

        Returns (CanonicalTileArrays, hops_traversed). Guaranteed hops <= max_delta_depth.
        """
        manifest = self.manifests.get(scan_id)
        if manifest is None or tile_id not in manifest:
            raise TileCodecError("TILE_NOT_FOUND", f"No tile {tile_id!r} at scan {scan_id}")

        target_hash = manifest[tile_id].tile_hash

        # Walk backward to nearest BASE keyframe
        chain: list[bytes] = []
        cur_hash = target_hash
        while True:
            blob = self.objects[cur_hash]
            magic = blob[:4]
            if magic == TB9C_BASE_MAGIC:
                base_blob = blob
                break
            if magic == TB9C_DELTA_MAGIC:
                chain.append(blob)
                parent_hash = blob[12:44]
                cur_hash = parent_hash
                if len(chain) > self.max_delta_depth:
                    raise TileCodecError("DELTA_DEPTH_EXCEEDED", f"Chain exceeded {self.max_delta_depth} hops")
            else:
                raise TileCodecError("INVALID_MAGIC", f"Unknown DAG node magic {magic!r}")

        arrays, base_meta = decode_tb9c_base_arrays(base_blob)
        if int(base_meta["quant_step"]) > 1:  # type: ignore[arg-type]
            arrays = _sort_canonical_arrays(arrays)
        n_hops = len(chain)
        for hop_i, delta_blob in enumerate(reversed(chain)):
            arrays, _ = _apply_delta(arrays, delta_blob, verify_sha=(hop_i == n_hops - 1))

        return arrays, len(chain)


# ---------------------------------------------------------------------------
# Tier 1 Crypto (TB9S AES-256-GCM) & TBM9 RFC 6962 Merkle Proof Binding
# ---------------------------------------------------------------------------

def _tile_scope_uuid(namespace: bytes, tile_id: str) -> UUID:
    return UUID(bytes=hashlib.sha256(namespace + tile_id.encode("utf-8")).digest()[:16])


def encrypt_tb9c_tile(
    tile_bytes: bytes,
    *,
    dek: bytes,
    dataset_id: str | UUID,
    tile_id: str,
    upload_id: str | UUID | None = None,
    staging_attempt_id: str | UUID | None = None,
) -> tuple[bytes, bytes]:
    """Wrap a TB9C-BASE or TB9C-DELTA tile inside locked Tier 1 TB9S AES-256-GCM streaming format.

    Returns (encrypted_tb9s_bytes, plaintext_tile_sha256).
    """
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "DEK must be 32 bytes")
    tile_sha = hashlib.sha256(tile_bytes).digest()
    up_id = _tile_scope_uuid(b"TB9C-UP", tile_id) if upload_id is None else upload_id
    att_id = _tile_scope_uuid(b"TB9C-ATT", tile_id) if staging_attempt_id is None else staging_attempt_id
    encrypted = tb9s_encrypt_stream(
        tile_bytes,
        staging_dek=dek,
        dataset_id=dataset_id,
        upload_id=up_id,
        staging_attempt_id=att_id,
    )
    return encrypted, tile_sha


def decrypt_tb9c_tile(
    encrypted_tb9s: bytes,
    *,
    dek: bytes,
    dataset_id: str | UUID,
    tile_id: str,
    upload_id: str | UUID | None = None,
    staging_attempt_id: str | UUID | None = None,
    expected_tile_sha256: bytes | None = None,
) -> bytes:
    """Decrypt a TB9S-wrapped TB9C tile and verify its SHA-256 digest (fails closed)."""
    up_id = _tile_scope_uuid(b"TB9C-UP", tile_id) if upload_id is None else upload_id
    att_id = _tile_scope_uuid(b"TB9C-ATT", tile_id) if staging_attempt_id is None else staging_attempt_id
    plaintext = tb9s_decrypt_stream(
        encrypted_tb9s,
        staging_dek=dek,
        dataset_id=dataset_id,
        upload_id=up_id,
        staging_attempt_id=att_id,
    )
    if expected_tile_sha256 is not None:
        if hashlib.sha256(plaintext).digest() != expected_tile_sha256:
            raise CryptoValidationError("TILE_HASH_MISMATCH", "Decrypted TB9C tile SHA-256 mismatch")
    return plaintext


def compute_tb9c_merkle_leaf(
    *,
    dataset_id: str | UUID,
    scan_id: int,
    tile_id: str,
    tile_hash: bytes,
    points_sha256: bytes,
    point_count: int,
) -> bytes:
    """Canonical TBM9 RFC 6962 leaf preimage binding dataset, scan, tile, content hash, and points digest."""
    if len(tile_hash) != 32 or len(points_sha256) != 32:
        raise TileCodecError("INVALID_HASH", "tile_hash and points_sha256 must be 32 bytes")
    return (
        b"TB9C-LEAF-V1"
        + uuid_to_bytes16(dataset_id)
        + struct.pack(">QI", scan_id, point_count)
        + lp(tile_id)
        + tile_hash
        + points_sha256
    )


def build_scan_merkle_tree(
    *,
    dataset_id: str | UUID,
    scan_id: int,
    entries: Sequence[TileDagEntry],
) -> Tbm9Tree:
    """Build a locked Tier 1 TBM9 RFC 6962 Merkle tree over a scan's tile DAG entries."""
    ordered = sorted(entries, key=lambda e: e.tile_id)
    leaves = [
        compute_tb9c_merkle_leaf(
            dataset_id=dataset_id,
            scan_id=scan_id,
            tile_id=e.tile_id,
            tile_hash=e.tile_hash,
            points_sha256=e.points_sha256,
            point_count=e.point_count,
        )
        for e in ordered
    ]
    return Tbm9Tree.from_leaf_preimages(leaves)
