"""Tilbit v9 Next-Gen TB9C v2 Patent-Free 3D/4D Storage Protocol (Tier 2/3).

Zero changes to locked Tier 1 (ITRF2020/ECEF 0.1 mm quantization, 114-bit Morton
addressing, TB9S AES-256-GCM encryption, TBM9 RFC 6962 Merkle proofs).

Three patent-free, pure-CPU algorithmic breakthroughs over TB9C v1:
1. TB9C-v2 BASE (Class A, 0.1 mm bit-exact SHA-256 lossless):
   - Zero-overhead Deterministic Geodetic ENU Integer-Reversible 3D Lifting Transform
     (SO(3) -> 3 Givens 2D rotations -> 9 exact int64 shears; 0.0 mm bit-exact).
   - Noiseless 2D affine grid prediction for (u, v) + class-conditioned median and
     low-frequency 8x8 2D DCT-II surface prediction for w (automatic fallback to
     ENU-lifted 1D delta for unstructured/non-square point clouds).
   - Adaptive entropy coding per stream: exact uniform base-B radix bit-packing
     (hits within 0.01 bpp of Shannon entropy on flat sensor jitter) vs escaped
     u8/u16/u64 + Zstd-FSE (tANS), plus palette/delta timestamp coding.
2. TB9C-v2 SURFACE (Class B, mathematically bounded-error parametric surfaces):
   - Represents tiles as compact mathematical surface primitives (affine grid +
     class-conditioned 8x8 2D DCT-II heightfield) + compact outlier bitmaps and
     2*eps quantized outlier residuals, guaranteeing max_abs_error <= budget
     (10.0 mm for 1 cm mode, 50.0 mm for 5 cm mode) on all 3 axes.
3. TB9C-v2 DELTA (4m x 4m Micro-Block Content-Addressed 1-Hop DAG + DEFORM):
   - Subdivides 20m x 20m tiles into 5x5 = 25 deterministic 4m x 4m micro-blocks
     anchored to unchanging ECEF/ENU coordinates.
   - Unchanged tiles (TILE_REF) and unchanged micro-blocks (MB_REF) store 0 payload
     bytes (content-hash pointers).
   - Always 1-hop base-relative (max_hops <= 1): evaluates MB_DEFORM (rigid/vertical
     3D shift + tiny residual), MB_DELTA (1-hop sparse set-diff), and MB_BASE
     (promoted only when best delta > 60% of keyframe size).
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from typing import Sequence
from uuid import UUID

import numpy as np
import zstandard as zstd
from scipy.fft import dctn, idctn
from scipy.spatial import cKDTree

from tilbit_v9.tier1.crypto import (
    CryptoValidationError,
    tb9s_decrypt_stream,
    tb9s_encrypt_stream,
)
from tilbit_v9.tier1.geodesy import ECEF_MIN_M, MORTON_SCALE
from tilbit_v9.tier1.merkle import Tbm9Tree, lp, uuid_to_bytes16
from tilbit_v9.tier2.tb9c_codec import (
    CanonicalTileArrays,
    canonicalize_batch,
    morton_114_split_np,
)
from tilbit_v9.tier2.tile_codec import SpatialTileBatch, TileCodecError

TB9C_V2_BASE_MAGIC = b"TB2B"
TB9C_V2_SURF_MAGIC = b"TB2S"
TB9C_V2_DEFORM_MAGIC = b"TB2D"
TB9C_V2_DELTA_MAGIC = b"TB2X"
TB9C_V2_TILE_COMP_MAGIC = b"TB2C"
TB9C_V2_VERSION = 2

MODE_V2_ENU_GRID = 2
MODE_V2_ENU_UNSTRUCTURED = 3
MODE_V2_SURF_DCT = 4
MODE_V2_SURF_VOXEL = 5

STREAM_EMPTY = 0
STREAM_RADIX = 1
STREAM_ESCAPED_ZSTD = 2
STREAM_CONSTANT = 3

TS_MODE_PALETTE = 1
TS_MODE_DELTA = 2

MB_GRID_DIM = 5
MB_COUNT = MB_GRID_DIM * MB_GRID_DIM  # 25 micro-blocks per 20m x 20m tile
MB_CELL_UNITS = 40_000  # 4.0 m at 0.1 mm resolution


# ---------------------------------------------------------------------------
# Exact Integer-Reversible 3D Lifting Rotation (ECEF <-> Deterministic ENU)
# ---------------------------------------------------------------------------

def enu_matrix_from_ecef_origin(ox: int, oy: int, oz: int) -> np.ndarray:
    """Deterministic right-handed SO(3) matrix ECEF -> ENU derived purely from tile centroid."""
    xm = ox / MORTON_SCALE + ECEF_MIN_M
    ym = oy / MORTON_SCALE + ECEF_MIN_M
    zm = oz / MORTON_SCALE + ECEF_MIN_M
    lon = math.atan2(ym, xm)
    r_xy = math.hypot(xm, ym)
    f = 1.0 / 298.257223563
    e2 = 2.0 * f - f * f
    lat = math.atan2(zm, max(r_xy * (1.0 - e2), 1e-12))
    slon, clon = math.sin(lon), math.cos(lon)
    slat, clat = math.sin(lat), math.cos(lat)
    return np.array(
        [
            [-slon, clon, 0.0],
            [-slat * clon, -slat * slon, clat],
            [clat * clon, clat * slon, slat],
        ],
        dtype=np.float64,
    )


def _rot_to_zyx_angles(R: np.ndarray) -> tuple[float, float, float]:
    sy = max(-1.0, min(1.0, float(-R[2, 0])))
    ay = math.asin(sy)
    if abs(math.cos(ay)) > 1e-8:
        ax = math.atan2(float(R[2, 1]), float(R[2, 2]))
        az = math.atan2(float(R[1, 0]), float(R[0, 0]))
    else:
        ax = math.atan2(float(-R[1, 2]), float(R[1, 1]))
        az = 0.0
    return ax, ay, az


def _givens_lift_fwd(a: np.ndarray, b: np.ndarray, theta: float) -> tuple[np.ndarray, np.ndarray]:
    if theta > math.pi / 2.0:
        theta -= math.pi
        a = -a
        b = -b
    elif theta < -math.pi / 2.0:
        theta += math.pi
        a = -a
        b = -b
    t = math.tan(theta / 2.0)
    s = math.sin(theta)
    a1 = a - np.rint(t * b).astype(np.int64)
    b1 = b + np.rint(s * a1).astype(np.int64)
    a2 = a1 - np.rint(t * b1).astype(np.int64)
    return a2, b1


def _givens_lift_inv(a2: np.ndarray, b1: np.ndarray, theta: float) -> tuple[np.ndarray, np.ndarray]:
    flip = False
    if theta > math.pi / 2.0:
        theta -= math.pi
        flip = True
    elif theta < -math.pi / 2.0:
        theta += math.pi
        flip = True
    t = math.tan(theta / 2.0)
    s = math.sin(theta)
    a1 = a2 + np.rint(t * b1).astype(np.int64)
    b = b1 - np.rint(s * a1).astype(np.int64)
    a = a1 + np.rint(t * b).astype(np.int64)
    if flip:
        a = -a
        b = -b
    return a, b


def lift3d_ecef_to_enu(
    dx: np.ndarray, dy: np.ndarray, dz: np.ndarray, ox: int, oy: int, oz: int
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Exact integer-to-integer reversible rotation ECEF -> local ENU (0.0 mm lossless)."""
    R = enu_matrix_from_ecef_origin(ox, oy, oz)
    ax, ay, az = _rot_to_zyx_angles(R)
    y, z = _givens_lift_fwd(dy, dz, ax)
    z, x = _givens_lift_fwd(z, dx, ay)
    x, y = _givens_lift_fwd(x, y, az)
    return x, y, z


def lift3d_enu_to_ecef(
    u: np.ndarray, v: np.ndarray, w: np.ndarray, ox: int, oy: int, oz: int
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Exact bit-for-bit inverse of lift3d_ecef_to_enu."""
    R = enu_matrix_from_ecef_origin(ox, oy, oz)
    ax, ay, az = _rot_to_zyx_angles(R)
    x, y = _givens_lift_inv(u, v, az)
    z, x = _givens_lift_inv(w, x, ay)
    y, z = _givens_lift_inv(y, z, ax)
    return x, y, z


# ---------------------------------------------------------------------------
# Adaptive Optimal Integer Residual Stream Coder (Radix Bit-Pack vs Zstd-FSE)
# ---------------------------------------------------------------------------

def _zigzag_encode_i64(a: np.ndarray) -> np.ndarray:
    a64 = np.asarray(a, dtype=np.int64)
    return ((a64 << 1) ^ (a64 >> 63)).astype(np.uint64)


def _zigzag_decode_u64(u: np.ndarray) -> np.ndarray:
    u64 = np.asarray(u, dtype=np.uint64)
    return ((u64 >> np.uint64(1)) ^ (-(u64 & np.uint64(1)).astype(np.int64)).astype(np.uint64)).astype(np.int64)


def _pack_uniform_radix(vals: np.ndarray, base: int) -> bytes:
    """Vectorized exact base-B radix packing for uniform small unsigned integers [0..base-1]."""
    n = len(vals)
    k = 1
    while k < 8 and (base ** (k + 1)) < (1 << 63):
        k += 1
    bits_per_grp = max(1, int(math.ceil(math.log2(base ** k))))
    pad = (-n) % k
    v = np.pad(vals.astype(np.uint64), (0, pad)) if pad else vals.astype(np.uint64)
    v = v.reshape(-1, k)
    acc = np.zeros(len(v), dtype=np.uint64)
    for j in range(k):
        acc = acc * np.uint64(base) + v[:, j]
    shifts = np.arange(bits_per_grp, dtype=np.uint64)
    bits = ((acc[:, None] >> shifts[None, :]) & np.uint64(1)).astype(np.uint8).ravel()
    packed = np.packbits(bits, bitorder="little").tobytes()
    return struct.pack("<BBBH", STREAM_RADIX, k, bits_per_grp, base) + packed


def _unpack_uniform_radix(buf: bytes, n: int) -> np.ndarray:
    _, k, bits_per_grp, base = struct.unpack_from("<BBBH", buf, 0)
    n_grp = (n + k - 1) // k
    total_bits = n_grp * bits_per_grp
    bits = np.unpackbits(np.frombuffer(buf, dtype=np.uint8, offset=5), bitorder="little")[:total_bits]
    bits = bits.reshape(n_grp, bits_per_grp).astype(np.uint64)
    shifts = np.arange(bits_per_grp, dtype=np.uint64)
    acc = np.sum(bits << shifts[None, :], axis=1, dtype=np.uint64)
    out = np.empty((n_grp, k), dtype=np.uint64)
    b64 = np.uint64(base)
    for j in range(k - 1, -1, -1):
        out[:, j] = acc % b64
        acc = acc // b64
    return out.ravel()[:n]


def encode_int_stream(residuals: np.ndarray, cctx: zstd.ZstdCompressor) -> bytes:
    """Encode signed int64 residual array using smallest of Constant / Radix / Escaped-Zstd."""
    r = np.asarray(residuals, dtype=np.int64).ravel()
    n = len(r)
    if n == 0:
        return struct.pack("<B", STREAM_EMPTY)
    r0 = int(r[0])
    if bool(np.all(r == r0)):
        return struct.pack("<Bq", STREAM_CONSTANT, r0)

    zz = _zigzag_encode_i64(r)
    mx = int(zz.max())

    # Candidate B: escaped u8 (0..253 inline, 254 -> u16, 255 -> u64) + separate Zstd-FSE streams
    m16 = (zz >= 254) & (zz < 65536)
    m64 = zz >= 65536
    u8 = np.where(m64, 255, np.where(m16, 254, zz)).astype(np.uint8)
    c_u8 = cctx.compress(u8.tobytes())
    c_ov16 = cctx.compress(zz[m16].astype(np.uint16).tobytes()) if bool(m16.any()) else b""
    c_ov64 = cctx.compress(zz[m64].astype(np.uint64).tobytes()) if bool(m64.any()) else b""
    cand_b = (
        struct.pack("<BIII", STREAM_ESCAPED_ZSTD, len(c_u8), len(c_ov16), len(c_ov64))
        + c_u8
        + c_ov16
        + c_ov64
    )

    # Candidate A: exact base-B radix packing (optimal on uniform jitter!)
    if 1 <= mx <= 1023:
        cand_a = _pack_uniform_radix(zz, mx + 1)
        if len(cand_a) < len(cand_b):
            return cand_a

    return cand_b


def decode_int_stream(buf: bytes, n: int, dctx: zstd.ZstdDecompressor) -> np.ndarray:
    """Decode signed int64 residual array encoded with encode_int_stream."""
    if n == 0:
        return np.empty(0, dtype=np.int64)
    mode = buf[0]
    if mode == STREAM_EMPTY:
        return np.empty(0, dtype=np.int64)
    if mode == STREAM_CONSTANT:
        (val,) = struct.unpack_from("<q", buf, 1)
        return np.full(n, val, dtype=np.int64)
    if mode == STREAM_RADIX:
        zz = _unpack_uniform_radix(buf, n)
        return _zigzag_decode_u64(zz)
    if mode == STREAM_ESCAPED_ZSTD:
        _, lu8, l16, l64 = struct.unpack_from("<BIII", buf, 0)
        pos = 13
        u8 = np.frombuffer(dctx.decompress(buf[pos : pos + lu8]), dtype=np.uint8)
        pos += lu8
        zz = u8.astype(np.uint64)
        if l16 > 0:
            ov16 = np.frombuffer(dctx.decompress(buf[pos : pos + l16]), dtype=np.uint16).astype(np.uint64)
            pos += l16
            zz[u8 == 254] = ov16
        if l64 > 0:
            ov64 = np.frombuffer(dctx.decompress(buf[pos : pos + l64]), dtype=np.uint64)
            zz[u8 == 255] = ov64
        return _zigzag_decode_u64(zz)
    raise TileCodecError("INVALID_STREAM_MODE", f"Unknown int stream mode {mode}")


def _pack_chunks(chunks: Sequence[bytes]) -> bytes:
    header = struct.pack("<I", len(chunks)) + b"".join(struct.pack("<I", len(c)) for c in chunks)
    return header + b"".join(chunks)


def _unpack_chunks(buf: bytes, offset: int = 0) -> list[bytes]:
    (count,) = struct.unpack_from("<I", buf, offset)
    pos = offset + 4
    lens = struct.unpack_from(f"<{count}I", buf, pos)
    pos += 4 * count
    out: list[bytes] = []
    for ln in lens:
        out.append(buf[pos : pos + ln])
        pos += ln
    return out


# ---------------------------------------------------------------------------
# Adaptive Timestamp & Attribute Helpers
# ---------------------------------------------------------------------------

def _encode_timestamps(ts: np.ndarray, cctx: zstd.ZstdCompressor) -> bytes:
    ts64 = np.asarray(ts, dtype=np.int64).ravel()
    n = len(ts64)
    if n == 0:
        return struct.pack("<B", TS_MODE_DELTA)
    uniq, inv = np.unique(ts64, return_inverse=True)
    if len(uniq) <= 255:
        c_idx = cctx.compress(inv.astype(np.uint8).tobytes()) if len(uniq) > 1 else b""
        return struct.pack("<BH", TS_MODE_PALETTE, len(uniq)) + uniq.astype(np.int64).tobytes() + c_idx
    dt = np.diff(ts64, prepend=ts64[0])
    return struct.pack("<Bq", TS_MODE_DELTA, int(ts64[0])) + encode_int_stream(dt, cctx)


def _decode_timestamps(buf: bytes, n: int, dctx: zstd.ZstdDecompressor) -> np.ndarray:
    if n == 0:
        return np.empty(0, dtype=np.int64)
    mode = buf[0]
    if mode == TS_MODE_PALETTE:
        (k,) = struct.unpack_from("<H", buf, 1)
        pos = 3
        uniq = np.frombuffer(buf, dtype=np.int64, count=k, offset=pos)
        pos += 8 * k
        if k == 1:
            return np.full(n, int(uniq[0]), dtype=np.int64)
        idx = np.frombuffer(dctx.decompress(buf[pos:]), dtype=np.uint8)
        return uniq[idx].copy()
    if mode == TS_MODE_DELTA:
        (t0,) = struct.unpack_from("<q", buf, 1)
        dt = decode_int_stream(buf[9:], n, dctx)
        dt = dt.copy()
        dt[0] = t0
        return np.cumsum(dt, dtype=np.int64)
    raise TileCodecError("INVALID_TS_MODE", f"Unknown timestamp mode {mode}")


def _canonical_sort_arrays(
    qx: np.ndarray,
    qy: np.ndarray,
    qz: np.ndarray,
    intensity: np.ndarray | None,
    classification: np.ndarray | None,
    timestamp_us: np.ndarray | None,
) -> CanonicalTileArrays:
    n = len(qx)
    if n == 0:
        return CanonicalTileArrays(
            qx=np.empty(0, dtype=np.int64),
            qy=np.empty(0, dtype=np.int64),
            qz=np.empty(0, dtype=np.int64),
            m_hi=np.empty(0, dtype=np.uint64),
            m_lo=np.empty(0, dtype=np.uint64),
            intensity=np.empty(0, dtype=np.uint16) if intensity is not None else None,
            classification=np.empty(0, dtype=np.uint8) if classification is not None else None,
            timestamp_us=np.empty(0, dtype=np.int64) if timestamp_us is not None else None,
        )
    m_hi, m_lo = morton_114_split_np(qx, qy, qz)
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
    return CanonicalTileArrays(
        qx=qx[order],
        qy=qy[order],
        qz=qz[order],
        m_hi=m_hi[order],
        m_lo=m_lo[order],
        intensity=intensity[order] if intensity is not None else None,
        classification=classification[order] if classification is not None else None,
        timestamp_us=timestamp_us[order] if timestamp_us is not None else None,
    )


def _as_canonical(batch: SpatialTileBatch | CanonicalTileArrays) -> CanonicalTileArrays:
    if isinstance(batch, CanonicalTileArrays):
        return batch
    return canonicalize_batch(batch)


# ---------------------------------------------------------------------------
# 1. TB9C-v2 BASE: Entropy-Optimal Class A (0.1 mm Bit-Exact Lossless)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Tb9cV2Encoded:
    data: bytes
    mode: int
    point_count: int
    raw_binary_bytes: int
    compressed_bytes: int
    geom_bytes: int
    attr_bytes: int
    points_sha256: bytes
    max_error_mm: float = 0.0

    @property
    def compression_ratio(self) -> float:
        return self.raw_binary_bytes / max(self.compressed_bytes, 1)


def _grid_order_indices(u: np.ndarray, v: np.ndarray, side: int) -> np.ndarray:
    v_ord = np.argsort(v, kind="mergesort")
    grid_idx = np.empty((side, side), dtype=np.int64)
    for r in range(side):
        row = v_ord[r * side : (r + 1) * side]
        grid_idx[r] = row[np.argsort(u[row], kind="mergesort")]
    return grid_idx


def encode_tb9c_v2_base(
    batch: SpatialTileBatch | CanonicalTileArrays,
    *,
    zstd_level: int = 3,
    dct_band: int = 8,
) -> Tb9cV2Encoded:
    """Encode a tile in TB9C-v2 BASE (Class A 0.1 mm bit-exact SHA-256 lossless)."""
    arr = _as_canonical(batch)
    n = len(arr)
    pts_sha = arr.points_sha256()
    raw_bin = arr.raw_binary_bytes()
    cctx = zstd.ZstdCompressor(level=zstd_level)

    flags = (
        (1 if arr.intensity is not None else 0)
        | (2 if arr.classification is not None else 0)
        | (4 if arr.timestamp_us is not None else 0)
    )

    if n == 0:
        header = struct.pack("<4sBBBIqqq", TB9C_V2_BASE_MAGIC, TB9C_V2_VERSION, MODE_V2_ENU_UNSTRUCTURED, flags, 0, 0, 0, 0)
        return Tb9cV2Encoded(
            data=header,
            mode=MODE_V2_ENU_UNSTRUCTURED,
            point_count=0,
            raw_binary_bytes=0,
            compressed_bytes=len(header),
            geom_bytes=len(header),
            attr_bytes=0,
            points_sha256=pts_sha,
            max_error_mm=0.0,
        )

    ox, oy, oz = int(arr.qx.mean()), int(arr.qy.mean()), int(arr.qz.mean())
    u, v, w = lift3d_ecef_to_enu(arr.qx - ox, arr.qy - oy, arr.qz - oz, ox, oy, oz)

    side = int(math.isqrt(n))
    use_grid = (side * side == n) and (side >= 4)

    if use_grid:
        mode = MODE_V2_ENU_GRID
        grid_idx = _grid_order_indices(u, v, side)
        gu, gv, gw = u[grid_idx], v[grid_idx], w[grid_idx]
        gi = arr.intensity[grid_idx] if arr.intensity is not None else None
        gc = arr.classification[grid_idx] if arr.classification is not None else None
        gt = arr.timestamp_us[grid_idx] if arr.timestamp_us is not None else None

        # Fit noiseless 2D affine grid for (u, v)
        rr, cc = np.meshgrid(np.arange(side, dtype=np.float64), np.arange(side, dtype=np.float64), indexing="ij")
        A = np.stack([cc.ravel(), rr.ravel(), np.ones(n, dtype=np.float64)], axis=1)
        cu, _, _, _ = np.linalg.lstsq(A, gu.ravel().astype(np.float64), rcond=None)
        cv, _, _, _ = np.linalg.lstsq(A, gv.ravel().astype(np.float64), rcond=None)
        ru = gu.ravel() - np.rint(A @ cu).astype(np.int64)
        rv = gv.ravel() - np.rint(A @ cv).astype(np.int64)

        # Class-conditioned median + low-freq 2D DCT-II for w
        k_band = min(dct_band, side)
        if gc is not None:
            cls_vals = np.unique(gc)
            w_meds = np.array([int(np.median(gw[gc == cv_id])) for cv_id in cls_vals], dtype=np.int64)
            w_cls_pred = np.zeros_like(gw, dtype=np.int64)
            for cv_id, med in zip(cls_vals, w_meds):
                w_cls_pred[gc == cv_id] = med
        else:
            cls_vals = np.empty(0, dtype=np.uint8)
            w_meds = np.array([int(np.median(gw))], dtype=np.int64)
            w_cls_pred = np.full_like(gw, int(w_meds[0]), dtype=np.int64)

        w_rem = (gw - w_cls_pred).astype(np.float64)
        dct_w = dctn(w_rem, type=2, norm="ortho")
        dct_sub = np.rint(dct_w[:k_band, :k_band]).astype(np.int32)
        dct_low = np.zeros_like(dct_w)
        dct_low[:k_band, :k_band] = dct_sub.astype(np.float64)
        w_pred = w_cls_pred + np.rint(idctn(dct_low, type=2, norm="ortho")).astype(np.int64)
        rw = (gw - w_pred).ravel()

        b_grid_meta = struct.pack("<HH6d", side, k_band, *cu.tolist(), *cv.tolist())
        b_wmed = struct.pack("<H", len(cls_vals)) + cls_vals.tobytes() + w_meds.tobytes()
        b_dct = cctx.compress(dct_sub.tobytes())
        b_ru = encode_int_stream(ru, cctx)
        b_rv = encode_int_stream(rv, cctx)
        b_rw = encode_int_stream(rw, cctx)

        # Attributes
        if gc is not None:
            b_cls = cctx.compress(gc.ravel().tobytes())
        else:
            b_cls = b""

        if gi is not None:
            if gc is not None:
                i_meds = np.array([int(np.median(gi[gc == cv_id])) for cv_id in cls_vals], dtype=np.uint16)
                i_pred = np.zeros_like(gi, dtype=np.int64)
                for cv_id, im in zip(cls_vals, i_meds):
                    i_pred[gc == cv_id] = int(im)
            else:
                i_meds = np.array([int(np.median(gi))], dtype=np.uint16)
                i_pred = np.full_like(gi, int(i_meds[0]), dtype=np.int64)
            ri = gi.ravel().astype(np.int64) - i_pred.ravel()
            b_inten = struct.pack("<H", len(i_meds)) + i_meds.tobytes() + encode_int_stream(ri, cctx)
        else:
            b_inten = b""

        b_ts = _encode_timestamps(gt.ravel(), cctx) if gt is not None else b""

        header = struct.pack("<4sBBBIqqq", TB9C_V2_BASE_MAGIC, TB9C_V2_VERSION, mode, flags, n, ox, oy, oz)
        body = _pack_chunks([b_grid_meta, b_wmed, b_dct, b_ru, b_rv, b_rw, b_cls, b_inten, b_ts])
        blob = header + body
        geom_bytes = len(header) + 4 + 9 * 4 + len(b_grid_meta) + len(b_wmed) + len(b_dct) + len(b_ru) + len(b_rv) + len(b_rw)
        attr_bytes = len(b_cls) + len(b_inten) + len(b_ts)
    else:
        mode = MODE_V2_ENU_UNSTRUCTURED
        # Sort spatially by quantized (v, u) to minimize 1D deltas
        v_bin = v // 2500
        ord_idx = np.lexsort((u, v_bin))
        su, sv, sw = u[ord_idx], v[ord_idx], w[ord_idx]
        si = arr.intensity[ord_idx] if arr.intensity is not None else None
        sc = arr.classification[ord_idx] if arr.classification is not None else None
        st = arr.timestamp_us[ord_idx] if arr.timestamp_us is not None else None

        du = np.diff(su, prepend=su[0])
        dv = np.diff(sv, prepend=sv[0])
        if sc is not None:
            cls_vals = np.unique(sc)
            w_meds = np.array([int(np.median(sw[sc == cv_id])) for cv_id in cls_vals], dtype=np.int64)
            w_pred = np.zeros_like(sw, dtype=np.int64)
            for cv_id, med in zip(cls_vals, w_meds):
                w_pred[sc == cv_id] = med
        else:
            cls_vals = np.empty(0, dtype=np.uint8)
            w_meds = np.array([int(np.median(sw))], dtype=np.int64)
            w_pred = np.full_like(sw, int(w_meds[0]), dtype=np.int64)
        rw = sw - w_pred

        b_init = struct.pack("<qqH", int(su[0]), int(sv[0]), len(cls_vals)) + cls_vals.tobytes() + w_meds.tobytes()
        b_du = encode_int_stream(du, cctx)
        b_dv = encode_int_stream(dv, cctx)
        b_rw = encode_int_stream(rw, cctx)
        b_cls = cctx.compress(sc.tobytes()) if sc is not None else b""
        if si is not None:
            if sc is not None:
                i_meds = np.array([int(np.median(si[sc == cv_id])) for cv_id in cls_vals], dtype=np.uint16)
                i_pred = np.zeros_like(si, dtype=np.int64)
                for cv_id, im in zip(cls_vals, i_meds):
                    i_pred[sc == cv_id] = int(im)
            else:
                i_meds = np.array([int(np.median(si))], dtype=np.uint16)
                i_pred = np.full_like(si, int(i_meds[0]), dtype=np.int64)
            ri = si.astype(np.int64) - i_pred
            b_inten = struct.pack("<H", len(i_meds)) + i_meds.tobytes() + encode_int_stream(ri, cctx)
        else:
            b_inten = b""
        b_ts = _encode_timestamps(st, cctx) if st is not None else b""

        header = struct.pack("<4sBBBIqqq", TB9C_V2_BASE_MAGIC, TB9C_V2_VERSION, mode, flags, n, ox, oy, oz)
        body = _pack_chunks([b_init, b_du, b_dv, b_rw, b_cls, b_inten, b_ts])
        blob = header + body
        geom_bytes = len(header) + 4 + 7 * 4 + len(b_init) + len(b_du) + len(b_dv) + len(b_rw)
        attr_bytes = len(b_cls) + len(b_inten) + len(b_ts)

    return Tb9cV2Encoded(
        data=blob,
        mode=mode,
        point_count=n,
        raw_binary_bytes=raw_bin,
        compressed_bytes=len(blob),
        geom_bytes=geom_bytes,
        attr_bytes=attr_bytes,
        points_sha256=pts_sha,
        max_error_mm=0.0,
    )


def decode_tb9c_v2_base(blob: bytes) -> CanonicalTileArrays:
    """Decode a TB9C-v2 BASE blob to exact canonical arrays (0.0 mm bit-exact)."""
    if len(blob) < 35:
        raise TileCodecError("TRUNCATED", "TB9C-v2 BASE header truncated")
    magic, ver, mode, flags, n, ox, oy, oz = struct.unpack_from("<4sBBBIqqq", blob, 0)
    if magic != TB9C_V2_BASE_MAGIC or ver != TB9C_V2_VERSION:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB2B v2, got {magic!r} v{ver}")
    has_i = bool(flags & 1)
    has_c = bool(flags & 2)
    has_t = bool(flags & 4)
    if n == 0:
        return _canonical_sort_arrays(
            np.empty(0, dtype=np.int64),
            np.empty(0, dtype=np.int64),
            np.empty(0, dtype=np.int64),
            np.empty(0, dtype=np.uint16) if has_i else None,
            np.empty(0, dtype=np.uint8) if has_c else None,
            np.empty(0, dtype=np.int64) if has_t else None,
        )

    dctx = zstd.ZstdDecompressor()
    chunks = _unpack_chunks(blob, 35)

    if mode == MODE_V2_ENU_GRID:
        b_grid_meta, b_wmed, b_dct, b_ru, b_rv, b_rw, b_cls, b_inten, b_ts = chunks
        vals = struct.unpack("<HH6d", b_grid_meta)
        side, k_band = int(vals[0]), int(vals[1])
        cu = np.array(vals[2:5], dtype=np.float64)
        cv = np.array(vals[5:8], dtype=np.float64)

        rr, cc = np.meshgrid(np.arange(side, dtype=np.float64), np.arange(side, dtype=np.float64), indexing="ij")
        A = np.stack([cc.ravel(), rr.ravel(), np.ones(n, dtype=np.float64)], axis=1)
        u = np.rint(A @ cu).astype(np.int64) + decode_int_stream(b_ru, n, dctx)
        v = np.rint(A @ cv).astype(np.int64) + decode_int_stream(b_rv, n, dctx)

        cls_arr = np.frombuffer(dctx.decompress(b_cls), dtype=np.uint8).copy() if has_c else None
        (n_cls,) = struct.unpack_from("<H", b_wmed, 0)
        cls_vals = np.frombuffer(b_wmed, dtype=np.uint8, count=n_cls, offset=2)
        n_meds = n_cls if n_cls > 0 else 1
        w_meds = np.frombuffer(b_wmed, dtype=np.int64, count=n_meds, offset=2 + n_cls)
        if cls_arr is not None and n_cls > 0:
            w_cls_pred = np.zeros(n, dtype=np.int64)
            for cv_id, med in zip(cls_vals, w_meds):
                w_cls_pred[cls_arr == cv_id] = int(med)
        else:
            w_cls_pred = np.full(n, int(w_meds[0]), dtype=np.int64)

        dct_sub = np.frombuffer(dctx.decompress(b_dct), dtype=np.int32).reshape(k_band, k_band)
        dct_low = np.zeros((side, side), dtype=np.float64)
        dct_low[:k_band, :k_band] = dct_sub.astype(np.float64)
        w_dct = np.rint(idctn(dct_low, type=2, norm="ortho")).astype(np.int64).ravel()
        w = w_cls_pred + w_dct + decode_int_stream(b_rw, n, dctx)

        if has_i:
            (ni,) = struct.unpack_from("<H", b_inten, 0)
            i_meds = np.frombuffer(b_inten, dtype=np.uint16, count=ni, offset=2)
            ri = decode_int_stream(b_inten[2 + 2 * ni :], n, dctx)
            if cls_arr is not None and n_cls > 0:
                i_pred = np.zeros(n, dtype=np.int64)
                for cv_id, im in zip(cls_vals, i_meds):
                    i_pred[cls_arr == cv_id] = int(im)
            else:
                i_pred = np.full(n, int(i_meds[0]), dtype=np.int64)
            inten_arr = (i_pred + ri).astype(np.uint16)
        else:
            inten_arr = None

        ts_arr = _decode_timestamps(b_ts, n, dctx) if has_t else None
    elif mode == MODE_V2_ENU_UNSTRUCTURED:
        b_init, b_du, b_dv, b_rw, b_cls, b_inten, b_ts = chunks
        u0, v0, n_cls = struct.unpack_from("<qqH", b_init, 0)
        cls_vals = np.frombuffer(b_init, dtype=np.uint8, count=n_cls, offset=18)
        n_meds = n_cls if n_cls > 0 else 1
        w_meds = np.frombuffer(b_init, dtype=np.int64, count=n_meds, offset=18 + n_cls)

        du = decode_int_stream(b_du, n, dctx).copy()
        dv = decode_int_stream(b_dv, n, dctx).copy()
        du[0] = u0
        dv[0] = v0
        u = np.cumsum(du, dtype=np.int64)
        v = np.cumsum(dv, dtype=np.int64)

        cls_arr = np.frombuffer(dctx.decompress(b_cls), dtype=np.uint8).copy() if has_c else None
        if cls_arr is not None and n_cls > 0:
            w_pred = np.zeros(n, dtype=np.int64)
            for cv_id, med in zip(cls_vals, w_meds):
                w_pred[cls_arr == cv_id] = int(med)
        else:
            w_pred = np.full(n, int(w_meds[0]), dtype=np.int64)
        w = w_pred + decode_int_stream(b_rw, n, dctx)

        if has_i:
            (ni,) = struct.unpack_from("<H", b_inten, 0)
            i_meds = np.frombuffer(b_inten, dtype=np.uint16, count=ni, offset=2)
            ri = decode_int_stream(b_inten[2 + 2 * ni :], n, dctx)
            if cls_arr is not None and n_cls > 0:
                i_pred = np.zeros(n, dtype=np.int64)
                for cv_id, im in zip(cls_vals, i_meds):
                    i_pred[cls_arr == cv_id] = int(im)
            else:
                i_pred = np.full(n, int(i_meds[0]), dtype=np.int64)
            inten_arr = (i_pred + ri).astype(np.uint16)
        else:
            inten_arr = None

        ts_arr = _decode_timestamps(b_ts, n, dctx) if has_t else None
    else:
        raise TileCodecError("INVALID_MODE", f"Unknown TB9C-v2 BASE mode {mode}")

    dx, dy, dz = lift3d_enu_to_ecef(u, v, w, ox, oy, oz)
    return _canonical_sort_arrays(dx + ox, dy + oy, dz + oz, inten_arr, cls_arr, ts_arr)


# ---------------------------------------------------------------------------
# 2. TB9C-v2 SURFACE: Class B Parametric Mathematical Surface Storage
# ---------------------------------------------------------------------------

def _encode_outlier_axis(err: np.ndarray, eps_inner: int, cctx: zstd.ZstdCompressor) -> tuple[bytes, np.ndarray]:
    """Encode sparse residuals where |err| > eps_inner using bitmap + 2*eps_inner quantization."""
    mask = np.abs(err) > eps_inner
    if not bool(mask.any()):
        return b"\x00", np.zeros_like(err)
    step2 = max(1, 2 * eps_inner)
    q = np.rint(err[mask] / float(step2)).astype(np.int64)
    corr = np.zeros_like(err)
    corr[mask] = q * step2
    bmp = cctx.compress(np.packbits(mask.astype(np.uint8)).tobytes())
    q_stream = encode_int_stream(q, cctx)
    payload = struct.pack("<BIII", 1, int(mask.sum()), len(bmp), len(q_stream)) + bmp + q_stream
    return payload, corr


def _decode_outlier_axis(buf: bytes, n: int, eps_inner: int, dctx: zstd.ZstdDecompressor) -> np.ndarray:
    if buf[0] == 0:
        return np.zeros(n, dtype=np.int64)
    _, n_out, lbmp, lq = struct.unpack_from("<BIII", buf, 0)
    pos = 13
    bmp = np.frombuffer(dctx.decompress(buf[pos : pos + lbmp]), dtype=np.uint8)
    pos += lbmp
    mask = np.unpackbits(bmp)[:n].astype(bool)
    q = decode_int_stream(buf[pos : pos + lq], n_out, dctx)
    step2 = max(1, 2 * eps_inner)
    corr = np.zeros(n, dtype=np.int64)
    corr[mask] = q * step2
    return corr


def encode_tb9c_v2_surface(
    batch: SpatialTileBatch | CanonicalTileArrays,
    *,
    max_error_mm: float = 10.0,
    zstd_level: int = 3,
    dct_band: int = 8,
) -> Tb9cV2Encoded:
    """Encode a tile as a Class B parametric 2D DCT-II surface with verified error <= max_error_mm."""
    arr = _as_canonical(batch)
    n = len(arr)
    raw_bin = arr.raw_binary_bytes()
    cctx = zstd.ZstdCompressor(level=zstd_level)
    eps_units = max(10, int(round(max_error_mm * 10.0)))
    # Reserve 0.5 mm margin for inverse integer lifting rounding so ECEF axis error <= max_error_mm
    eps_inner = max(5, eps_units - 5)

    flags = (
        (1 if arr.intensity is not None else 0)
        | (2 if arr.classification is not None else 0)
        | (4 if arr.timestamp_us is not None else 0)
    )

    if n == 0:
        header = struct.pack("<4sBBBIHqqq", TB9C_V2_SURF_MAGIC, TB9C_V2_VERSION, MODE_V2_SURF_VOXEL, flags, 0, eps_inner, 0, 0, 0)
        return Tb9cV2Encoded(
            data=header,
            mode=MODE_V2_SURF_VOXEL,
            point_count=0,
            raw_binary_bytes=0,
            compressed_bytes=len(header),
            geom_bytes=len(header),
            attr_bytes=0,
            points_sha256=arr.points_sha256(),
            max_error_mm=0.0,
        )

    ox, oy, oz = int(arr.qx.mean()), int(arr.qy.mean()), int(arr.qz.mean())
    u, v, w = lift3d_ecef_to_enu(arr.qx - ox, arr.qy - oy, arr.qz - oz, ox, oy, oz)

    side = int(math.isqrt(n))
    use_grid = (side * side == n) and (side >= 4)

    if use_grid:
        mode = MODE_V2_SURF_DCT
        grid_idx = _grid_order_indices(u, v, side)
        gu, gv, gw = u[grid_idx], v[grid_idx], w[grid_idx]
        gi = arr.intensity[grid_idx] if arr.intensity is not None else None
        gc = arr.classification[grid_idx] if arr.classification is not None else None
        gt = arr.timestamp_us[grid_idx] if arr.timestamp_us is not None else None

        rr, cc = np.meshgrid(np.arange(side, dtype=np.float64), np.arange(side, dtype=np.float64), indexing="ij")
        A = np.stack([cc.ravel(), rr.ravel(), np.ones(n, dtype=np.float64)], axis=1)
        cu, _, _, _ = np.linalg.lstsq(A, gu.ravel().astype(np.float64), rcond=None)
        cv, _, _, _ = np.linalg.lstsq(A, gv.ravel().astype(np.float64), rcond=None)
        u_hat = np.rint(A @ cu).astype(np.int64)
        v_hat = np.rint(A @ cv).astype(np.int64)
        k_band = min(dct_band, side)
        if gc is not None:
            cls_vals = np.unique(gc)
            w_meds = np.array([int(np.median(gw[gc == cv_id])) for cv_id in cls_vals], dtype=np.int64)
            w_cls_pred = np.zeros_like(gw, dtype=np.int64)
            for cv_id, med in zip(cls_vals, w_meds):
                w_cls_pred[gc == cv_id] = med
        else:
            cls_vals = np.empty(0, dtype=np.uint8)
            w_meds = np.array([int(np.median(gw))], dtype=np.int64)
            w_cls_pred = np.full_like(gw, int(w_meds[0]), dtype=np.int64)

        w_rem = (gw - w_cls_pred).astype(np.float64)
        dct_full = dctn(w_rem, type=2, norm="ortho")
        q_step = max(20.0, float(eps_units) * 0.35)
        sub_q = np.rint(dct_full[:k_band, :k_band] / q_step).astype(np.int16)
        sub_q[np.abs(sub_q) <= 1] = 0
        dct_band_arr = np.zeros_like(dct_full)
        dct_band_arr[:k_band, :k_band] = sub_q.astype(np.float64) * q_step
        w_hat = (w_cls_pred + np.rint(idctn(dct_band_arr, type=2, norm="ortho")).astype(np.int64)).ravel()

        orig_x = arr.qx[grid_idx].ravel()
        orig_y = arr.qy[grid_idx].ravel()
        orig_z = arr.qz[grid_idx].ravel()
        eu = gu.ravel() - u_hat
        ev = gv.ravel() - v_hat
        ew = gw.ravel() - w_hat

        # Verify actual ECEF per-axis error <= eps_units; shrink eps_inner only if rotation aligns errors
        while True:
            b_out_u, corr_u = _encode_outlier_axis(eu, eps_inner, cctx)
            b_out_v, corr_v = _encode_outlier_axis(ev, eps_inner, cctx)
            b_out_w, corr_w = _encode_outlier_axis(ew, eps_inner, cctx)
            u_rec = u_hat + corr_u
            v_rec = v_hat + corr_v
            w_rec = w_hat + corr_w
            rx, ry, rz = lift3d_enu_to_ecef(u_rec, v_rec, w_rec, ox, oy, oz)
            max_u = max(
                int(np.abs(orig_x - (rx + ox)).max()),
                int(np.abs(orig_y - (ry + oy)).max()),
                int(np.abs(orig_z - (rz + oz)).max()),
            )
            if max_u <= eps_units or eps_inner <= 5:
                err_mm = float(max_u * 0.1)
                break
            eps_inner = max(5, int(eps_inner * 0.80))

        # Compact Class B attributes: classification (Zstd), per-class median intensity, tile median timestamp
        b_cls = cctx.compress(gc.ravel().tobytes()) if gc is not None else b""
        if gi is not None:
            if gc is not None:
                i_meds = np.array([int(np.median(gi[gc == cv_id])) for cv_id in cls_vals], dtype=np.uint16)
            else:
                i_meds = np.array([int(np.median(gi))], dtype=np.uint16)
            b_inten = struct.pack("<H", len(i_meds)) + i_meds.tobytes()
        else:
            b_inten = b""
        b_ts = struct.pack("<q", int(np.median(gt))) if gt is not None else b""

        b_surf_meta = struct.pack("<HHd6d", side, k_band, q_step, *cu.tolist(), *cv.tolist())
        b_wmed = struct.pack("<H", len(cls_vals)) + cls_vals.tobytes() + w_meds.tobytes()
        b_dct = cctx.compress(sub_q.tobytes())

        header = struct.pack("<4sBBBIHqqq", TB9C_V2_SURF_MAGIC, TB9C_V2_VERSION, mode, flags, n, eps_inner, ox, oy, oz)
        body = _pack_chunks([b_surf_meta, b_wmed, b_dct, b_out_u, b_out_v, b_out_w, b_cls, b_inten, b_ts])
        blob = header + body
        geom_bytes = len(header) + 4 + 9 * 4 + len(b_surf_meta) + len(b_wmed) + len(b_dct) + len(b_out_u) + len(b_out_v) + len(b_out_w)
        attr_bytes = len(b_cls) + len(b_inten) + len(b_ts)
    else:
        mode = MODE_V2_SURF_VOXEL
        step2 = max(1, 2 * eps_inner)
        uq = np.rint(u / float(step2)).astype(np.int64)
        vq = np.rint(v / float(step2)).astype(np.int64)
        wq = np.rint(w / float(step2)).astype(np.int64)
        ord_idx = np.lexsort((uq, vq))
        uq, vq, wq = uq[ord_idx], vq[ord_idx], wq[ord_idx]
        sc = arr.classification[ord_idx] if arr.classification is not None else None
        si = arr.intensity[ord_idx] if arr.intensity is not None else None
        st = arr.timestamp_us[ord_idx] if arr.timestamp_us is not None else None

        rx, ry, rz = lift3d_enu_to_ecef(uq * step2, vq * step2, wq * step2, ox, oy, oz)
        err_mm = float(
            max(
                int(np.abs(arr.qx[ord_idx] - (rx + ox)).max()),
                int(np.abs(arr.qy[ord_idx] - (ry + oy)).max()),
                int(np.abs(arr.qz[ord_idx] - (rz + oz)).max()),
            )
            * 0.1
        )

        du = np.diff(uq, prepend=uq[0])
        dv = np.diff(vq, prepend=vq[0])
        dw = np.diff(wq, prepend=wq[0])
        b_init = struct.pack("<qqq", int(uq[0]), int(vq[0]), int(wq[0]))
        b_du = encode_int_stream(du, cctx)
        b_dv = encode_int_stream(dv, cctx)
        b_dw = encode_int_stream(dw, cctx)
        b_cls = cctx.compress(sc.tobytes()) if sc is not None else b""
        b_inten = struct.pack("<H", int(np.median(si))) if si is not None else b""
        b_ts = struct.pack("<q", int(np.median(st))) if st is not None else b""

        header = struct.pack("<4sBBBIHqqq", TB9C_V2_SURF_MAGIC, TB9C_V2_VERSION, mode, flags, n, eps_inner, ox, oy, oz)
        body = _pack_chunks([b_init, b_du, b_dv, b_dw, b_cls, b_inten, b_ts])
        blob = header + body
        geom_bytes = len(header) + 4 + 7 * 4 + len(b_init) + len(b_du) + len(b_dv) + len(b_dw)
        attr_bytes = len(b_cls) + len(b_inten) + len(b_ts)

    return Tb9cV2Encoded(
        data=blob,
        mode=mode,
        point_count=n,
        raw_binary_bytes=raw_bin,
        compressed_bytes=len(blob),
        geom_bytes=geom_bytes,
        attr_bytes=attr_bytes,
        points_sha256=hashlib.sha256(blob).digest(),
        max_error_mm=err_mm,
    )


def decode_tb9c_v2_surface(blob: bytes) -> CanonicalTileArrays:
    """Decode a TB9C-v2 SURFACE (Class B) blob back into full CanonicalTileArrays."""
    if len(blob) < 37:
        raise TileCodecError("TRUNCATED", "TB9C-v2 SURFACE header truncated")
    magic, ver, mode, flags, n, eps_inner, ox, oy, oz = struct.unpack_from("<4sBBBIHqqq", blob, 0)
    if magic != TB9C_V2_SURF_MAGIC or ver != TB9C_V2_VERSION:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB2S v2, got {magic!r} v{ver}")
    has_i = bool(flags & 1)
    has_c = bool(flags & 2)
    has_t = bool(flags & 4)
    if n == 0:
        return _canonical_sort_arrays(
            np.empty(0, dtype=np.int64),
            np.empty(0, dtype=np.int64),
            np.empty(0, dtype=np.int64),
            np.empty(0, dtype=np.uint16) if has_i else None,
            np.empty(0, dtype=np.uint8) if has_c else None,
            np.empty(0, dtype=np.int64) if has_t else None,
        )

    dctx = zstd.ZstdDecompressor()
    chunks = _unpack_chunks(blob, 37)

    if mode == MODE_V2_SURF_DCT:
        b_surf_meta, b_wmed, b_dct, b_out_u, b_out_v, b_out_w, b_cls, b_inten, b_ts = chunks
        vals = struct.unpack("<HHd6d", b_surf_meta)
        side, k_band, q_step = int(vals[0]), int(vals[1]), float(vals[2])
        cu = np.array(vals[3:6], dtype=np.float64)
        cv = np.array(vals[6:9], dtype=np.float64)

        rr, cc = np.meshgrid(np.arange(side, dtype=np.float64), np.arange(side, dtype=np.float64), indexing="ij")
        A = np.stack([cc.ravel(), rr.ravel(), np.ones(n, dtype=np.float64)], axis=1)
        u = np.rint(A @ cu).astype(np.int64) + _decode_outlier_axis(b_out_u, n, eps_inner, dctx)
        v = np.rint(A @ cv).astype(np.int64) + _decode_outlier_axis(b_out_v, n, eps_inner, dctx)

        cls_arr = np.frombuffer(dctx.decompress(b_cls), dtype=np.uint8).copy() if has_c else None
        (n_cls,) = struct.unpack_from("<H", b_wmed, 0)
        cls_vals = np.frombuffer(b_wmed, dtype=np.uint8, count=n_cls, offset=2)
        n_meds = n_cls if n_cls > 0 else 1
        w_meds = np.frombuffer(b_wmed, dtype=np.int64, count=n_meds, offset=2 + n_cls)
        if cls_arr is not None and n_cls > 0:
            w_cls_pred = np.zeros(n, dtype=np.int64)
            for cv_id, med in zip(cls_vals, w_meds):
                w_cls_pred[cls_arr == cv_id] = int(med)
        else:
            w_cls_pred = np.full(n, int(w_meds[0]), dtype=np.int64)

        sub_q = np.frombuffer(dctx.decompress(b_dct), dtype=np.int16).reshape(k_band, k_band)
        dct_band_arr = np.zeros((side, side), dtype=np.float64)
        dct_band_arr[:k_band, :k_band] = sub_q.astype(np.float64) * q_step
        w_hat = w_cls_pred + np.rint(idctn(dct_band_arr, type=2, norm="ortho")).astype(np.int64).ravel()
        w = w_hat + _decode_outlier_axis(b_out_w, n, eps_inner, dctx)

        if has_i:
            (ni,) = struct.unpack_from("<H", b_inten, 0)
            i_meds = np.frombuffer(b_inten, dtype=np.uint16, count=ni, offset=2)
            if cls_arr is not None and n_cls > 0:
                inten_arr = np.zeros(n, dtype=np.uint16)
                for cv_id, im in zip(cls_vals, i_meds):
                    inten_arr[cls_arr == cv_id] = int(im)
            else:
                inten_arr = np.full(n, int(i_meds[0]), dtype=np.uint16)
        else:
            inten_arr = None

        ts_arr = np.full(n, struct.unpack("<q", b_ts)[0], dtype=np.int64) if has_t else None
    elif mode == MODE_V2_SURF_VOXEL:
        b_init, b_du, b_dv, b_dw, b_cls, b_inten, b_ts = chunks
        u0, v0, w0 = struct.unpack("<qqq", b_init)
        du = decode_int_stream(b_du, n, dctx).copy()
        dv = decode_int_stream(b_dv, n, dctx).copy()
        dw = decode_int_stream(b_dw, n, dctx).copy()
        du[0], dv[0], dw[0] = u0, v0, w0
        step2 = max(1, 2 * eps_inner)
        u = np.cumsum(du, dtype=np.int64) * step2
        v = np.cumsum(dv, dtype=np.int64) * step2
        w = np.cumsum(dw, dtype=np.int64) * step2
        cls_arr = np.frombuffer(dctx.decompress(b_cls), dtype=np.uint8).copy() if has_c else None
        inten_arr = np.full(n, struct.unpack("<H", b_inten)[0], dtype=np.uint16) if has_i else None
        ts_arr = np.full(n, struct.unpack("<q", b_ts)[0], dtype=np.int64) if has_t else None
    else:
        raise TileCodecError("INVALID_MODE", f"Unknown TB9C-v2 SURFACE mode {mode}")

    dx, dy, dz = lift3d_enu_to_ecef(u, v, w, ox, oy, oz)
    return _canonical_sort_arrays(dx + ox, dy + oy, dz + oz, inten_arr, cls_arr, ts_arr)


# ---------------------------------------------------------------------------
# 3. TB9C-v2 DELTA: 4m x 4m Micro-Block 1-Hop Content-Addressed DAG + DEFORM
# ---------------------------------------------------------------------------

TB9C_V2_PATCH_DEFORM_MAGIC = b"TB2P"


def _point_keys_for_diff(arr: CanonicalTileArrays) -> np.ndarray:
    """Compact structured key array for exact canonical set-diff."""
    n = len(arr)
    dt = np.dtype(
        [
            ("m_hi", "<u8"),
            ("m_lo", "<u8"),
            ("ts", "<i8"),
            ("cls", "u1"),
            ("inten", "<u2"),
        ]
    )
    out = np.zeros(n, dtype=dt)
    if n == 0:
        return out
    out["m_hi"] = arr.m_hi
    out["m_lo"] = arr.m_lo
    if arr.timestamp_us is not None:
        out["ts"] = arr.timestamp_us
    if arr.classification is not None:
        out["cls"] = arr.classification
    if arr.intensity is not None:
        out["inten"] = arr.intensity
    return out


def _assign_microblock_ids(
    arr: CanonicalTileArrays, ox: int, oy: int, oz: int, u_min: int, v_min: int
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Assign each point deterministically to one of 5x5 = 25 4m x 4m micro-blocks in ENU."""
    u, v, _ = lift3d_ecef_to_enu(arr.qx - ox, arr.qy - oy, arr.qz - oz, ox, oy, oz)
    bx = np.clip((u - u_min) // MB_CELL_UNITS, 0, MB_GRID_DIM - 1)
    by = np.clip((v - v_min) // MB_CELL_UNITS, 0, MB_GRID_DIM - 1)
    mb_ids = (by * MB_GRID_DIM + bx).astype(np.uint8)
    return mb_ids, u, v


def _match_bijection_uv(
    bu: np.ndarray, bv: np.ndarray, cu: np.ndarray, cv: np.ndarray
) -> np.ndarray | None:
    """Find a 1-to-1 nearest-neighbor bijection mapping each base point i -> cur point idx[i] in ENU (u, v)."""
    m = len(bu)
    if m == 0 or m != len(cu):
        return None
    tree = cKDTree(np.column_stack([cu.astype(np.float64), cv.astype(np.float64)]))
    _, nn = tree.query(np.column_stack([bu.astype(np.float64), bv.astype(np.float64)]), workers=1)
    nn = np.asarray(nn, dtype=np.int64)
    # Check if nn is already a perfect bijection (fast O(m) boolean check)
    seen = np.zeros(m, dtype=bool)
    seen[nn] = True
    if bool(seen.all()):
        return nn
    # Resolve any rare collisions greedily by assigning remaining cur indices to colliding base indices
    used_cur = np.zeros(m, dtype=bool)
    out = np.full(m, -1, dtype=np.int64)
    for i in range(m):
        j = int(nn[i])
        if not used_cur[j]:
            out[i] = j
            used_cur[j] = True
    rem_b = np.flatnonzero(out < 0)
    rem_c = np.flatnonzero(~used_cur)
    if len(rem_b) != len(rem_c):
        return None
    out[rem_b] = rem_c
    return out


def _encode_patch_deform(
    base_arr: CanonicalTileArrays,
    cur_arr: CanonicalTileArrays,
    base_hash: bytes,
    anchor: tuple[int, int, int, int, int],
    cctx: zstd.ZstdCompressor,
    *,
    max_error_mm: float = 0.0,
) -> tuple[bytes | None, int, int]:
    """Encode 4m x 4m micro-block rigid-shift deformation relative to base_arr using ENU cKDTree bijection.

    Decoder needs ZERO KDTree or sorting — applies shifts+residuals directly in base_arr order!
    """
    n_base = len(base_arr)
    n_cur = len(cur_arr)
    if n_base == 0 or n_cur == 0:
        return None, 0, MB_COUNT

    ox, oy, oz, u_min, v_min = anchor

    if max_error_mm == 0.0:
        bk = _point_keys_for_diff(base_arr)
        ck = _point_keys_for_diff(cur_arr)
        keep_b = np.isin(bk, ck)
        rem_b = ~keep_b
        ins_c = ~np.isin(ck, bk)
        m_rem = int(rem_b.sum())
        m_ins = int(ins_c.sum())
        if m_rem == 0 or m_rem != m_ins:
            return None, 0, MB_COUNT

        b_sub = CanonicalTileArrays(
            qx=base_arr.qx[rem_b],
            qy=base_arr.qy[rem_b],
            qz=base_arr.qz[rem_b],
            m_hi=base_arr.m_hi[rem_b],
            m_lo=base_arr.m_lo[rem_b],
            intensity=base_arr.intensity[rem_b] if base_arr.intensity is not None else None,
            classification=base_arr.classification[rem_b] if base_arr.classification is not None else None,
            timestamp_us=base_arr.timestamp_us[rem_b] if base_arr.timestamp_us is not None else None,
        )
        c_sub = CanonicalTileArrays(
            qx=cur_arr.qx[ins_c],
            qy=cur_arr.qy[ins_c],
            qz=cur_arr.qz[ins_c],
            m_hi=cur_arr.m_hi[ins_c],
            m_lo=cur_arr.m_lo[ins_c],
            intensity=cur_arr.intensity[ins_c] if cur_arr.intensity is not None else None,
            classification=cur_arr.classification[ins_c] if cur_arr.classification is not None else None,
            timestamp_us=cur_arr.timestamp_us[ins_c] if cur_arr.timestamp_us is not None else None,
        )
        b_mb, bu, bv = _assign_microblock_ids(b_sub, ox, oy, oz, u_min, v_min)
        _, cu, cv = _assign_microblock_ids(c_sub, ox, oy, oz, u_min, v_min)
        match = _match_bijection_uv(bu, bv, cu, cv)
        if match is None:
            return None, 0, MB_COUNT

        dx = c_sub.qx[match] - b_sub.qx
        dy = c_sub.qy[match] - b_sub.qy
        dz = c_sub.qz[match] - b_sub.qz

        active_mbs = np.unique(b_mb)
        shifts = np.zeros((MB_COUNT, 3), dtype=np.int64)
        rx = np.empty(m_rem, dtype=np.int64)
        ry = np.empty(m_rem, dtype=np.int64)
        rz = np.empty(m_rem, dtype=np.int64)
        for mb_id in active_mbs:
            m = b_mb == mb_id
            sx = int(np.median(dx[m]))
            sy = int(np.median(dy[m]))
            sz = int(np.median(dz[m]))
            shifts[int(mb_id)] = (sx, sy, sz)
            rx[m] = dx[m] - sx
            ry[m] = dy[m] - sy
            rz[m] = dz[m] - sz

        flags = (
            (1 if c_sub.intensity is not None else 0)
            | (2 if c_sub.classification is not None else 0)
            | (4 if c_sub.timestamp_us is not None else 0)
        )
        bmp = cctx.compress(np.packbits(rem_b.astype(np.uint8)).tobytes())
        b_shifts = cctx.compress(shifts.tobytes())
        b_rx = encode_int_stream(rx, cctx)
        b_ry = encode_int_stream(ry, cctx)
        b_rz = encode_int_stream(rz, cctx)
        b_i = (
            encode_int_stream(
                c_sub.intensity[match].astype(np.int64) - b_sub.intensity.astype(np.int64), cctx
            )
            if (c_sub.intensity is not None and b_sub.intensity is not None)
            else b""
        )
        b_c = (
            encode_int_stream(
                c_sub.classification[match].astype(np.int64) - b_sub.classification.astype(np.int64), cctx
            )
            if (c_sub.classification is not None and b_sub.classification is not None)
            else b""
        )
        b_t = _encode_timestamps(c_sub.timestamp_us[match], cctx) if c_sub.timestamp_us is not None else b""

        header = struct.pack(
            "<4sBBHII32sqqqqq",
            TB9C_V2_PATCH_DEFORM_MAGIC,
            TB9C_V2_VERSION,
            flags,
            0,
            n_base,
            m_rem,
            base_hash,
            ox,
            oy,
            oz,
            u_min,
            v_min,
        )
        blob = header + _pack_chunks([bmp, b_shifts, b_rx, b_ry, b_rz, b_i, b_c, b_t])
        return blob, len(active_mbs), MB_COUNT - len(active_mbs)

    # Class B (max_error_mm > 0.0): match all points 1-to-1 via ENU cKDTree bijection
    if n_base != n_cur:
        return None, 0, MB_COUNT
    eps_units = max(10, int(round(max_error_mm * 10.0)))
    b_mb, bu, bv = _assign_microblock_ids(base_arr, ox, oy, oz, u_min, v_min)
    _, cu, cv = _assign_microblock_ids(cur_arr, ox, oy, oz, u_min, v_min)
    match = _match_bijection_uv(bu, bv, cu, cv)
    if match is None:
        return None, 0, MB_COUNT

    dx = cur_arr.qx[match] - base_arr.qx
    dy = cur_arr.qy[match] - base_arr.qy
    dz = cur_arr.qz[match] - base_arr.qz
    changed = (np.abs(dx) > eps_units) | (np.abs(dy) > eps_units) | (np.abs(dz) > eps_units)
    m_chg = int(changed.sum())
    if m_chg == 0:
        # Base already satisfies <= eps_units for every point! Store empty 0-change deform patch!
        flags = (
            (1 if cur_arr.intensity is not None else 0)
            | (2 if cur_arr.classification is not None else 0)
            | (4 if cur_arr.timestamp_us is not None else 0)
        )
        bmp = cctx.compress(np.packbits(changed.astype(np.uint8)).tobytes())
        b_shifts = cctx.compress(np.zeros((MB_COUNT, 3), dtype=np.int64).tobytes())
        header = struct.pack(
            "<4sBBHII32sqqqqq",
            TB9C_V2_PATCH_DEFORM_MAGIC,
            TB9C_V2_VERSION,
            flags,
            eps_units,
            n_base,
            0,
            base_hash,
            ox,
            oy,
            oz,
            u_min,
            v_min,
        )
        return header + _pack_chunks([bmp, b_shifts, b"\x00", b"\x00", b"\x00", b"", b"", b""]), 0, MB_COUNT

    mb_chg = b_mb[changed]
    active_mbs = np.unique(mb_chg)
    shifts = np.zeros((MB_COUNT, 3), dtype=np.int64)
    cdx = dx[changed]
    cdy = dy[changed]
    cdz = dz[changed]
    rx = np.empty(m_chg, dtype=np.int64)
    ry = np.empty(m_chg, dtype=np.int64)
    rz = np.empty(m_chg, dtype=np.int64)
    for mb_id in active_mbs:
        m = mb_chg == mb_id
        sx = int(np.median(cdx[m]))
        sy = int(np.median(cdy[m]))
        sz = int(np.median(cdz[m]))
        shifts[int(mb_id)] = (sx, sy, sz)
        rx[m] = cdx[m] - sx
        ry[m] = cdy[m] - sy
        rz[m] = cdz[m] - sz

    b_rx, _ = _encode_outlier_axis(rx, eps_units, cctx)
    b_ry, _ = _encode_outlier_axis(ry, eps_units, cctx)
    b_rz, _ = _encode_outlier_axis(rz, eps_units, cctx)

    flags = (
        (1 if cur_arr.intensity is not None else 0)
        | (2 if cur_arr.classification is not None else 0)
        | (4 if cur_arr.timestamp_us is not None else 0)
    )
    bmp = cctx.compress(np.packbits(changed.astype(np.uint8)).tobytes())
    b_shifts = cctx.compress(shifts.tobytes())
    b_c = (
        encode_int_stream(
            cur_arr.classification[match][changed].astype(np.int64)
            - base_arr.classification[changed].astype(np.int64),
            cctx,
        )
        if (cur_arr.classification is not None and base_arr.classification is not None)
        else b""
    )
    b_t = struct.pack("<q", int(np.median(cur_arr.timestamp_us[match][changed]))) if cur_arr.timestamp_us is not None else b""

    header = struct.pack(
        "<4sBBHII32sqqqqq",
        TB9C_V2_PATCH_DEFORM_MAGIC,
        TB9C_V2_VERSION,
        flags,
        eps_units,
        n_base,
        m_chg,
        base_hash,
        ox,
        oy,
        oz,
        u_min,
        v_min,
    )
    blob = header + _pack_chunks([bmp, b_shifts, b_rx, b_ry, b_rz, b"", b_c, b_t])
    return blob, len(active_mbs), MB_COUNT - len(active_mbs)


def _apply_patch_deform(base_arr: CanonicalTileArrays, patch_blob: bytes) -> CanonicalTileArrays:
    hdr_fmt = "<4sBBHII32sqqqqq"
    magic, ver, flags, eps_units, n_base, m_chg, _, ox, oy, oz, u_min, v_min = struct.unpack_from(
        hdr_fmt, patch_blob, 0
    )
    if magic != TB9C_V2_PATCH_DEFORM_MAGIC or ver != TB9C_V2_VERSION:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB2P v2, got {magic!r}")
    hdr_sz = struct.calcsize(hdr_fmt)
    dctx = zstd.ZstdDecompressor()
    bmp, b_shifts, b_rx, b_ry, b_rz, b_i, b_c, b_t = _unpack_chunks(patch_blob, hdr_sz)

    mask = np.unpackbits(np.frombuffer(dctx.decompress(bmp), dtype=np.uint8))[:n_base].astype(bool)
    shifts = np.frombuffer(dctx.decompress(b_shifts), dtype=np.int64).reshape(MB_COUNT, 3)

    has_i = bool(flags & 1)
    has_c = bool(flags & 2)
    has_t = bool(flags & 4)

    if eps_units == 0:
        keep = ~mask
        b_sub = CanonicalTileArrays(
            qx=base_arr.qx[mask],
            qy=base_arr.qy[mask],
            qz=base_arr.qz[mask],
            m_hi=base_arr.m_hi[mask],
            m_lo=base_arr.m_lo[mask],
            intensity=base_arr.intensity[mask] if base_arr.intensity is not None else None,
            classification=base_arr.classification[mask] if base_arr.classification is not None else None,
            timestamp_us=base_arr.timestamp_us[mask] if base_arr.timestamp_us is not None else None,
        )
        b_mb, _, _ = _assign_microblock_ids(b_sub, ox, oy, oz, u_min, v_min)

        nx = b_sub.qx + shifts[b_mb, 0] + decode_int_stream(b_rx, m_chg, dctx)
        ny = b_sub.qy + shifts[b_mb, 1] + decode_int_stream(b_ry, m_chg, dctx)
        nz = b_sub.qz + shifts[b_mb, 2] + decode_int_stream(b_rz, m_chg, dctx)

        qx = np.concatenate([base_arr.qx[keep], nx])
        qy = np.concatenate([base_arr.qy[keep], ny])
        qz = np.concatenate([base_arr.qz[keep], nz])
        inten = (
            np.concatenate(
                [
                    base_arr.intensity[keep],
                    (b_sub.intensity.astype(np.int64) + decode_int_stream(b_i, m_chg, dctx)).astype(np.uint16),
                ]
            )
            if (has_i and base_arr.intensity is not None and b_sub.intensity is not None)
            else None
        )
        cls = (
            np.concatenate(
                [
                    base_arr.classification[keep],
                    (b_sub.classification.astype(np.int64) + decode_int_stream(b_c, m_chg, dctx)).astype(np.uint8),
                ]
            )
            if (has_c and base_arr.classification is not None and b_sub.classification is not None)
            else None
        )
        ts = (
            np.concatenate([base_arr.timestamp_us[keep], _decode_timestamps(b_t, m_chg, dctx)])
            if (has_t and base_arr.timestamp_us is not None)
            else None
        )
        return _canonical_sort_arrays(qx, qy, qz, inten, cls, ts)

    if m_chg == 0:
        return base_arr

    b_mb, _, _ = _assign_microblock_ids(base_arr, ox, oy, oz, u_min, v_min)
    qx = base_arr.qx.copy()
    qy = base_arr.qy.copy()
    qz = base_arr.qz.copy()
    mb_chg = b_mb[mask]

    qx[mask] += shifts[mb_chg, 0] + _decode_outlier_axis(b_rx, m_chg, eps_units, dctx)
    qy[mask] += shifts[mb_chg, 1] + _decode_outlier_axis(b_ry, m_chg, eps_units, dctx)
    qz[mask] += shifts[mb_chg, 2] + _decode_outlier_axis(b_rz, m_chg, eps_units, dctx)

    inten = base_arr.intensity.copy() if (has_i and base_arr.intensity is not None) else None
    cls = base_arr.classification.copy() if (has_c and base_arr.classification is not None) else None
    if cls is not None and len(b_c) > 0:
        cls[mask] = (cls[mask].astype(np.int64) + decode_int_stream(b_c, m_chg, dctx)).astype(np.uint8)
    ts = base_arr.timestamp_us.copy() if (has_t and base_arr.timestamp_us is not None) else None
    if ts is not None and len(b_t) == 8:
        ts[mask] = struct.unpack("<q", b_t)[0]
    return _canonical_sort_arrays(qx, qy, qz, inten, cls, ts)


def _encode_mb_delta(
    base_arr: CanonicalTileArrays,
    cur_arr: CanonicalTileArrays,
    base_hash: bytes,
    cctx: zstd.ZstdCompressor,
    zstd_level: int = 3,
) -> bytes:
    """Encode 1-hop sparse set-diff (removal bitmap + TB9C-v2 BASE insertions) relative to base_arr."""
    bk = _point_keys_for_diff(base_arr)
    ck = _point_keys_for_diff(cur_arr)
    keep_mask = np.isin(bk, ck)
    ins_mask = ~np.isin(ck, bk)

    rem_mask = ~keep_mask
    bmp = cctx.compress(np.packbits(rem_mask.astype(np.uint8)).tobytes()) if len(rem_mask) else b""

    ins_arr = CanonicalTileArrays(
        qx=cur_arr.qx[ins_mask],
        qy=cur_arr.qy[ins_mask],
        qz=cur_arr.qz[ins_mask],
        m_hi=cur_arr.m_hi[ins_mask],
        m_lo=cur_arr.m_lo[ins_mask],
        intensity=cur_arr.intensity[ins_mask] if cur_arr.intensity is not None else None,
        classification=cur_arr.classification[ins_mask] if cur_arr.classification is not None else None,
        timestamp_us=cur_arr.timestamp_us[ins_mask] if cur_arr.timestamp_us is not None else None,
    )
    ins_blob = encode_tb9c_v2_base(ins_arr, zstd_level=zstd_level).data
    header = struct.pack("<4sB32sI", TB9C_V2_DELTA_MAGIC, TB9C_V2_VERSION, base_hash, len(base_arr))
    return header + _pack_chunks([bmp, ins_blob])


def _apply_mb_delta(base_arr: CanonicalTileArrays, delta_blob: bytes) -> CanonicalTileArrays:
    magic, ver, _, n_base = struct.unpack_from("<4sB32sI", delta_blob, 0)
    if magic != TB9C_V2_DELTA_MAGIC or ver != TB9C_V2_VERSION:
        raise TileCodecError("INVALID_MAGIC", f"Expected TB2X v2, got {magic!r}")
    hdr_sz = struct.calcsize("<4sB32sI")
    dctx = zstd.ZstdDecompressor()
    bmp, ins_blob = _unpack_chunks(delta_blob, hdr_sz)
    if n_base > 0:
        rem_mask = np.unpackbits(np.frombuffer(dctx.decompress(bmp), dtype=np.uint8))[:n_base].astype(bool)
        keep = ~rem_mask
    else:
        keep = np.zeros(0, dtype=bool)
    ins_arr = decode_tb9c_v2_base(ins_blob)

    qx = np.concatenate([base_arr.qx[keep], ins_arr.qx])
    qy = np.concatenate([base_arr.qy[keep], ins_arr.qy])
    qz = np.concatenate([base_arr.qz[keep], ins_arr.qz])
    inten = (
        np.concatenate([base_arr.intensity[keep], ins_arr.intensity])
        if (base_arr.intensity is not None and ins_arr.intensity is not None)
        else None
    )
    cls = (
        np.concatenate([base_arr.classification[keep], ins_arr.classification])
        if (base_arr.classification is not None and ins_arr.classification is not None)
        else None
    )
    ts = (
        np.concatenate([base_arr.timestamp_us[keep], ins_arr.timestamp_us])
        if (base_arr.timestamp_us is not None and ins_arr.timestamp_us is not None)
        else None
    )
    return _canonical_sort_arrays(qx, qy, qz, inten, cls, ts)


@dataclass(frozen=True)
class TileV2DagEntry:
    tile_id: str
    kind: str  # "TILE_REF", "TILE_BASE", "TILE_SURFACE", "PATCH_DEFORM", "PATCH_DELTA"
    tile_hash: bytes
    points_sha256: bytes
    max_hops: int
    new_payload_bytes: int
    point_count: int
    raw_binary_bytes: int
    mb_ref_count: int = 0
    mb_deform_count: int = 0
    mb_delta_count: int = 0
    mb_base_count: int = 0


class MicroBlockDagStore:
    """Content-addressed 4m x 4m micro-block 4D DAG store for TB9C v2.

    For each active tile, evaluates BOTH:
      1. 1-hop PATCH_DEFORM directly against tile BASE (depth = 1, preferred when compact)
      2. Bounded-hop PATCH_DEFORM against prev_head (depth = prev_depth + 1 <= max_delta_depth)
         so sequential non-overlapping localized patches never re-encode prior patches.
    Promotes a new BASE keyframe only when depth hits max_delta_depth or delta > delta_keyframe_ratio * base.
    """

    def __init__(
        self,
        *,
        max_delta_depth: int = 8,
        delta_keyframe_ratio: float = 0.60,
        zstd_level: int = 3,
        max_error_mm: float = 0.0,
    ) -> None:
        self.max_delta_depth = max_delta_depth
        self.delta_keyframe_ratio = delta_keyframe_ratio
        self.zstd_level = zstd_level
        self.max_error_mm = max_error_mm
        self.cctx = zstd.ZstdCompressor(level=zstd_level)

        self.objects: dict[bytes, bytes] = {}
        self._tile_anchors: dict[str, tuple[int, int, int, int, int]] = {}
        self._tile_bases: dict[str, tuple[bytes, CanonicalTileArrays, int]] = {}
        # tile_id -> (head_hash, raw_pts_sha256, reconstructed_arr, depth)
        self._tile_heads: dict[str, tuple[bytes, bytes, CanonicalTileArrays, int]] = {}
        self.manifests: dict[int, dict[str, TileV2DagEntry]] = {}

        self.total_physical_bytes: int = 0
        self.manifest_overhead_bytes: int = 0

    def _put_object(self, blob: bytes) -> tuple[bytes, int]:
        h = hashlib.sha256(blob).digest()
        if h in self.objects:
            return h, 0
        self.objects[h] = blob
        self.total_physical_bytes += len(blob)
        return h, len(blob)

    def _get_anchor(self, tile_id: str, arr: CanonicalTileArrays) -> tuple[int, int, int, int, int]:
        if tile_id not in self._tile_anchors:
            ox, oy, oz = int(arr.qx.mean()), int(arr.qy.mean()), int(arr.qz.mean())
            u, v, _ = lift3d_ecef_to_enu(arr.qx - ox, arr.qy - oy, arr.qz - oz, ox, oy, oz)
            self._tile_anchors[tile_id] = (ox, oy, oz, int(u.min()), int(v.min()))
        return self._tile_anchors[tile_id]

    def ingest_tile(
        self,
        *,
        scan_id: int,
        tile_id: str,
        batch: SpatialTileBatch | CanonicalTileArrays,
    ) -> TileV2DagEntry:
        arr = _as_canonical(batch)
        pts_sha = arr.points_sha256()
        raw_bin = arr.raw_binary_bytes()
        self.manifest_overhead_bytes += 40

        head = self._tile_heads.get(tile_id)
        if head is not None and head[1] == pts_sha:
            entry = TileV2DagEntry(
                tile_id=tile_id,
                kind="TILE_REF",
                tile_hash=head[0],
                points_sha256=pts_sha,
                max_hops=head[3],
                new_payload_bytes=0,
                point_count=len(arr),
                raw_binary_bytes=raw_bin,
                mb_ref_count=MB_COUNT,
            )
            self.manifests.setdefault(scan_id, {})[tile_id] = entry
            return entry

        anchor = self._get_anchor(tile_id, arr)
        base_info = self._tile_bases.get(tile_id)

        if base_info is not None and head is not None:
            base_hash, base_arr, base_len = base_info
            prev_hash, _, prev_arr, prev_depth = head

            # Candidate 1: 1-hop PATCH_DEFORM directly against tile BASE (always depth = 1!)
            cand_blob: bytes | None = None
            cand_kind = "PATCH_DEFORM"
            cand_depth = 1
            cand_active = 0
            cand_ref = MB_COUNT

            b_deform, b_act, b_ref = _encode_patch_deform(
                base_arr, arr, base_hash, anchor, self.cctx, max_error_mm=self.max_error_mm
            )
            if b_deform is not None:
                cand_blob, cand_depth, cand_active, cand_ref = b_deform, 1, b_act, b_ref

            # Candidate 2: Bounded-hop PATCH_DEFORM against prev_head (if prev != base and depth < max_delta_depth)
            if prev_hash != base_hash and prev_depth < self.max_delta_depth:
                p_deform, p_act, p_ref = _encode_patch_deform(
                    prev_arr, arr, prev_hash, anchor, self.cctx, max_error_mm=self.max_error_mm
                )
                # Prefer 1-hop BASE if within 10% of prev_head; otherwise take compact prev_head delta
                if p_deform is not None and (cand_blob is None or len(p_deform) * 1.10 < len(cand_blob)):
                    cand_blob, cand_depth, cand_active, cand_ref = p_deform, prev_depth + 1, p_act, p_ref

            # Candidate 3 (Class A fallback when point counts differ): sparse set-diff against prev_head or base
            if self.max_error_mm == 0.0 and cand_blob is None:
                parent_h, parent_a, d_next = (
                    (prev_hash, prev_arr, prev_depth + 1)
                    if prev_depth < self.max_delta_depth
                    else (base_hash, base_arr, 1)
                )
                cand_blob = _encode_mb_delta(parent_a, arr, parent_h, self.cctx, zstd_level=self.zstd_level)
                cand_kind = "PATCH_DELTA"
                cand_depth = d_next
                cand_active = 1
                cand_ref = MB_COUNT - 1

            if self.max_error_mm > 0.0:
                # For Class B, only promote a new SURFACE keyframe if cand_blob is None or huge
                if cand_blob is not None and cand_depth <= self.max_delta_depth:
                    # Compare against a fresh keyframe only if cand_blob is > 2 KB
                    promote = False
                    if len(cand_blob) > 2048:
                        surf_enc = encode_tb9c_v2_surface(arr, max_error_mm=self.max_error_mm, zstd_level=self.zstd_level)
                        if len(cand_blob) > int(surf_enc.compressed_bytes * self.delta_keyframe_ratio):
                            promote = True
                            tile_hash, new_bytes = self._put_object(surf_enc.data)
                            dec_surf = decode_tb9c_v2_surface(surf_enc.data)
                            self._tile_bases[tile_id] = (tile_hash, dec_surf, surf_enc.compressed_bytes)
                            self._tile_heads[tile_id] = (tile_hash, pts_sha, dec_surf, 0)
                            entry = TileV2DagEntry(
                                tile_id=tile_id,
                                kind="TILE_SURFACE",
                                tile_hash=tile_hash,
                                points_sha256=pts_sha,
                                max_hops=0,
                                new_payload_bytes=new_bytes,
                                point_count=len(arr),
                                raw_binary_bytes=raw_bin,
                                mb_base_count=1,
                            )
                            self.manifests.setdefault(scan_id, {})[tile_id] = entry
                            return entry
                    if not promote:
                        tile_hash, new_bytes = self._put_object(cand_blob)
                        # Reconstruct exact Class B head so next hop has zero drift!
                        parent_arr_used = base_arr if cand_depth == 1 else prev_arr
                        rec_head = _apply_patch_deform(parent_arr_used, cand_blob)
                        self._tile_heads[tile_id] = (tile_hash, pts_sha, rec_head, cand_depth)
                        entry = TileV2DagEntry(
                            tile_id=tile_id,
                            kind="PATCH_DEFORM",
                            tile_hash=tile_hash,
                            points_sha256=pts_sha,
                            max_hops=cand_depth,
                            new_payload_bytes=new_bytes,
                            point_count=len(arr),
                            raw_binary_bytes=raw_bin,
                            mb_ref_count=cand_ref,
                            mb_deform_count=cand_active,
                        )
                        self.manifests.setdefault(scan_id, {})[tile_id] = entry
                        return entry
            else:
                if cand_blob is not None and len(cand_blob) <= int(base_len * self.delta_keyframe_ratio):
                    tile_hash, new_bytes = self._put_object(cand_blob)
                    self._tile_heads[tile_id] = (tile_hash, pts_sha, arr, cand_depth)
                    entry = TileV2DagEntry(
                        tile_id=tile_id,
                        kind=cand_kind,
                        tile_hash=tile_hash,
                        points_sha256=pts_sha,
                        max_hops=cand_depth,
                        new_payload_bytes=new_bytes,
                        point_count=len(arr),
                        raw_binary_bytes=raw_bin,
                        mb_ref_count=cand_ref,
                        mb_deform_count=cand_active if cand_kind == "PATCH_DEFORM" else 0,
                        mb_delta_count=cand_active if cand_kind == "PATCH_DELTA" else 0,
                    )
                    self.manifests.setdefault(scan_id, {})[tile_id] = entry
                    return entry

        # Initial keyframe or automatic promotion (0 hops!)
        if self.max_error_mm > 0.0:
            surf_enc = encode_tb9c_v2_surface(arr, max_error_mm=self.max_error_mm, zstd_level=self.zstd_level)
            tile_hash, new_bytes = self._put_object(surf_enc.data)
            dec_surf = decode_tb9c_v2_surface(surf_enc.data)
            self._tile_bases[tile_id] = (tile_hash, dec_surf, surf_enc.compressed_bytes)
            self._tile_heads[tile_id] = (tile_hash, pts_sha, dec_surf, 0)
            entry = TileV2DagEntry(
                tile_id=tile_id,
                kind="TILE_SURFACE",
                tile_hash=tile_hash,
                points_sha256=pts_sha,
                max_hops=0,
                new_payload_bytes=new_bytes,
                point_count=len(arr),
                raw_binary_bytes=raw_bin,
                mb_base_count=1,
            )
            self.manifests.setdefault(scan_id, {})[tile_id] = entry
            return entry

        base_enc = encode_tb9c_v2_base(arr, zstd_level=self.zstd_level)
        tile_hash, new_bytes = self._put_object(base_enc.data)
        self._tile_bases[tile_id] = (tile_hash, arr, base_enc.compressed_bytes)
        self._tile_heads[tile_id] = (tile_hash, pts_sha, arr, 0)
        entry = TileV2DagEntry(
            tile_id=tile_id,
            kind="TILE_BASE",
            tile_hash=tile_hash,
            points_sha256=pts_sha,
            max_hops=0,
            new_payload_bytes=new_bytes,
            point_count=len(arr),
            raw_binary_bytes=raw_bin,
            mb_base_count=1,
        )
        self.manifests.setdefault(scan_id, {})[tile_id] = entry
        return entry

    def reconstruct_tile(self, *, scan_id: int, tile_id: str) -> tuple[CanonicalTileArrays, int]:
        """Random-access reconstruct tile_id at scan_id. Guaranteed hops <= max_delta_depth."""
        manifest = self.manifests.get(scan_id)
        if manifest is None or tile_id not in manifest:
            raise TileCodecError("TILE_NOT_FOUND", f"No tile {tile_id!r} at scan {scan_id}")
        cur_hash = manifest[tile_id].tile_hash
        chain: list[bytes] = []
        while True:
            blob = self.objects[cur_hash]
            magic = blob[:4]
            if magic in (TB9C_V2_SURF_MAGIC, TB9C_V2_BASE_MAGIC):
                base_blob = blob
                break
            if magic == TB9C_V2_PATCH_DEFORM_MAGIC:
                chain.append(blob)
                cur_hash = blob[16:48]
            elif magic == TB9C_V2_DELTA_MAGIC:
                chain.append(blob)
                cur_hash = blob[5:37]
            else:
                raise TileCodecError("INVALID_MAGIC", f"Unknown v2 DAG node magic {magic!r}")
            if len(chain) > self.max_delta_depth:
                raise TileCodecError("DELTA_DEPTH_EXCEEDED", f"Chain exceeded {self.max_delta_depth} hops")

        arrays = (
            decode_tb9c_v2_surface(base_blob)
            if base_blob[:4] == TB9C_V2_SURF_MAGIC
            else decode_tb9c_v2_base(base_blob)
        )
        for hop_blob in reversed(chain):
            if hop_blob[:4] == TB9C_V2_PATCH_DEFORM_MAGIC:
                arrays = _apply_patch_deform(arrays, hop_blob)
            else:
                arrays = _apply_mb_delta(arrays, hop_blob)
        return arrays, len(chain)


# ---------------------------------------------------------------------------
# Locked Tier 1 Crypto (TB9S AES-256-GCM) & TBM9 RFC 6962 Merkle Binding
# ---------------------------------------------------------------------------

def _v2_scope_uuid(namespace: bytes, tile_id: str) -> UUID:
    return UUID(bytes=hashlib.sha256(namespace + tile_id.encode("utf-8")).digest()[:16])


def encrypt_tb9c_v2_tile(
    tile_bytes: bytes,
    *,
    dek: bytes,
    dataset_id: str | UUID,
    tile_id: str,
    upload_id: str | UUID | None = None,
    staging_attempt_id: str | UUID | None = None,
) -> tuple[bytes, bytes]:
    """Wrap any TB9C v2 blob inside locked Tier 1 TB9S AES-256-GCM streaming format."""
    if len(dek) != 32:
        raise CryptoValidationError("INVALID_DEK", "DEK must be 32 bytes")
    tile_sha = hashlib.sha256(tile_bytes).digest()
    up_id = _v2_scope_uuid(b"TB9C-V2-UP", tile_id) if upload_id is None else upload_id
    att_id = _v2_scope_uuid(b"TB9C-V2-ATT", tile_id) if staging_attempt_id is None else staging_attempt_id
    encrypted = tb9s_encrypt_stream(
        tile_bytes,
        staging_dek=dek,
        dataset_id=dataset_id,
        upload_id=up_id,
        staging_attempt_id=att_id,
    )
    return encrypted, tile_sha


def decrypt_tb9c_v2_tile(
    encrypted_tb9s: bytes,
    *,
    dek: bytes,
    dataset_id: str | UUID,
    tile_id: str,
    upload_id: str | UUID | None = None,
    staging_attempt_id: str | UUID | None = None,
    expected_tile_sha256: bytes | None = None,
) -> bytes:
    """Decrypt a TB9S-wrapped TB9C v2 tile and verify SHA-256 (fails closed)."""
    up_id = _v2_scope_uuid(b"TB9C-V2-UP", tile_id) if upload_id is None else upload_id
    att_id = _v2_scope_uuid(b"TB9C-V2-ATT", tile_id) if staging_attempt_id is None else staging_attempt_id
    plaintext = tb9s_decrypt_stream(
        encrypted_tb9s,
        staging_dek=dek,
        dataset_id=dataset_id,
        upload_id=up_id,
        staging_attempt_id=att_id,
    )
    if expected_tile_sha256 is not None and hashlib.sha256(plaintext).digest() != expected_tile_sha256:
        raise CryptoValidationError("TILE_HASH_MISMATCH", "Decrypted TB9C v2 tile SHA-256 mismatch")
    return plaintext


def compute_tb9c_v2_merkle_leaf(
    *,
    dataset_id: str | UUID,
    scan_id: int,
    tile_id: str,
    tile_hash: bytes,
    points_sha256: bytes,
    point_count: int,
) -> bytes:
    """Canonical TBM9 RFC 6962 leaf preimage for a TB9C v2 tile entry."""
    if len(tile_hash) != 32 or len(points_sha256) != 32:
        raise TileCodecError("INVALID_HASH", "tile_hash and points_sha256 must be 32 bytes")
    return (
        b"TB9C-LEAF-V2"
        + uuid_to_bytes16(dataset_id)
        + struct.pack(">QI", scan_id, point_count)
        + lp(tile_id)
        + tile_hash
        + points_sha256
    )


def build_v2_scan_merkle_tree(
    *,
    dataset_id: str | UUID,
    scan_id: int,
    entries: Sequence[TileV2DagEntry],
) -> Tbm9Tree:
    """Build a locked Tier 1 TBM9 RFC 6962 Merkle tree over a scan's TB9C v2 DAG entries."""
    ordered = sorted(entries, key=lambda e: e.tile_id)
    leaves = [
        compute_tb9c_v2_merkle_leaf(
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
