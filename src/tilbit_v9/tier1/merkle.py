"""Tier 1 Irreversible Kernel: RFC 6962 TBM9 Subtree-Preorder Merkle Trees,
Level 1 & Level 2 Leaf Preimages, Inclusion/Consistency Proofs, and WORM Receipt Digests.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Sequence
from uuid import UUID

from tilbit_v9.tier1.crypto import data_class_code, jcs_dumps, lp, uuid_to_bytes16

TBM9_MAGIC = b"TBM9"
TBM9_HEADER_BYTES = 16
L1_LEAF_PREIMAGE_BYTES = 185


class MerkleError(ValueError):
    """Raised on any TBM9 / RFC 6962 Merkle validation or proof failure."""


def hash_leaf(data: bytes) -> bytes:
    """RFC 6962 H_leaf(x) = SHA256(0x00 || x)."""
    return hashlib.sha256(b"\x00" + data).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """RFC 6962 H_node(L, R) = SHA256(0x01 || L || R)."""
    if len(left) != 32 or len(right) != 32:
        raise MerkleError("Node hashes must be 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def largest_power_of_two_less_than(n: int) -> int:
    if n < 2:
        raise MerkleError(f"Cannot split n={n} < 2")
    return 1 << ((n - 1).bit_length() - 1)


# ---------------------------------------------------------------------------
# Level 1 & Level 2 Leaf Preimages (§2.4)
# ---------------------------------------------------------------------------

def build_l1_leaf_preimage(
    *,
    record_id: str | UUID,
    producer_sig: bytes | None,
    payload_sha256: bytes,
    plaintext_commitment: bytes,
    record_commitment: bytes,
    data_class: str,
) -> bytes:
    """Exact 185-byte Level 1 leaf preimage (§2.4)."""
    sig = b"\x00" * 64 if producer_sig is None else producer_sig
    if len(sig) != 64:
        raise MerkleError(f"producer_sig must be 64 bytes, got {len(sig)}")
    if len(payload_sha256) != 32 or len(plaintext_commitment) != 32 or len(record_commitment) != 32:
        raise MerkleError("All Level 1 SHA-256 hashes must be 32 bytes")
    preimage = (
        b"TILBIT9L"
        + uuid_to_bytes16(record_id)
        + sig
        + payload_sha256
        + plaintext_commitment
        + record_commitment
        + struct.pack(">B", data_class_code(data_class))
    )
    assert len(preimage) == L1_LEAF_PREIMAGE_BYTES
    return preimage


def build_l2_leaf_preimage(
    *,
    anchor_seq: int,
    event_id: str | UUID,
    dataset_id: str | UUID,
    event_type: str,
    payload_sha256: bytes,
    created_at_us: int,
) -> bytes:
    """Hash-only Level 2 leaf preimage (§2.4)."""
    if len(payload_sha256) != 32:
        raise MerkleError("payload_sha256 must be 32 bytes")
    return (
        b"TILBIT9E"
        + struct.pack(">Q", anchor_seq)
        + uuid_to_bytes16(event_id)
        + uuid_to_bytes16(dataset_id)
        + lp(event_type)
        + payload_sha256
        + struct.pack(">q", created_at_us)
    )


# ---------------------------------------------------------------------------
# WORM Receipt & Anchor Sequence Digests (§2.3, §2.4)
# ---------------------------------------------------------------------------

def compute_anchor_seq_list_sha256(anchor_seqs: Sequence[int]) -> bytes:
    """SHA256(concat(u64_be(seq) for seq in sorted(anchor_seqs)))."""
    buf = b"".join(struct.pack(">Q", s) for s in sorted(anchor_seqs))
    return hashlib.sha256(buf).digest()


def compute_tombstone_sha256(
    *,
    created_at_us: int,
    dataset_id: str,
    event_id: str,
    new_dek_write_fence_gen: int,
) -> bytes:
    """Non-self-referential erasure tombstone digest (§2.4)."""
    return hashlib.sha256(
        jcs_dumps({
            "created_at_us": created_at_us,
            "dataset_id": dataset_id,
            "event_id": event_id,
            "new_dek_write_fence_gen": new_dek_write_fence_gen,
            "op": "ERASE",
        })
    ).digest()


def compute_grant_revocation_payload_sha256(
    *,
    dataset_id: str,
    grant_id: str,
    revoked_at_us: int,
) -> bytes:
    """WORM grant revocation payload_sha256 (§2.4)."""
    return hashlib.sha256(
        jcs_dumps({
            "dataset_id": dataset_id,
            "grant_id": grant_id,
            "revoked_at_us": revoked_at_us,
        })
    ).digest()


# ---------------------------------------------------------------------------
# TBM9 Subtree-Preorder Merkle Tree + RFC 6962 Inclusion & Consistency Proofs
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Tbm9Tree:
    """RFC 6962 Merkle tree with TBM9 subtree-preorder serialization."""

    leaf_hashes: tuple[bytes, ...]
    preorder_nodes: tuple[bytes, ...]

    @property
    def size(self) -> int:
        return len(self.leaf_hashes)

    @property
    def root(self) -> bytes:
        return self.preorder_nodes[0]

    @classmethod
    def from_leaf_preimages(cls, preimages: Sequence[bytes]) -> "Tbm9Tree":
        if not preimages:
            raise MerkleError("TBM9 requires N >= 1 leaves (EMPTY_DAY writes no .merkle sidecar)")
        leaves = tuple(hash_leaf(p) for p in preimages)
        return cls.from_leaf_hashes(leaves)

    @classmethod
    def from_leaf_hashes(cls, leaf_hashes: Sequence[bytes]) -> "Tbm9Tree":
        if not leaf_hashes:
            raise MerkleError("TBM9 requires N >= 1 leaves")
        for h in leaf_hashes:
            if len(h) != 32:
                raise MerkleError("Each leaf hash must be 32 bytes")
        leaves = tuple(leaf_hashes)
        nodes: list[bytes] = []

        def _build(start: int, length: int) -> bytes:
            if length == 1:
                h = leaves[start]
                nodes.append(h)
                return h
            idx = len(nodes)
            nodes.append(b"")  # placeholder for subtree root
            k = largest_power_of_two_less_than(length)
            left = _build(start, k)
            right = _build(start + k, length - k)
            h = hash_node(left, right)
            nodes[idx] = h
            return h

        _build(0, len(leaves))
        return cls(leaf_hashes=leaves, preorder_nodes=tuple(nodes))

    def to_tbm9_bytes(self) -> bytes:
        n = self.size
        node_count = 2 * n - 1
        assert len(self.preorder_nodes) == node_count
        header = TBM9_MAGIC + struct.pack(">III", n, node_count, 0)
        return header + b"".join(self.preorder_nodes)

    @classmethod
    def from_tbm9_bytes(cls, data: bytes) -> "Tbm9Tree":
        if len(data) < TBM9_HEADER_BYTES:
            raise MerkleError("TBM9 data shorter than 16-byte header")
        if data[:4] != TBM9_MAGIC:
            raise MerkleError("Invalid TBM9 magic")
        n, node_count, reserved = struct.unpack(">III", data[4:16])
        if n < 1 or node_count != 2 * n - 1 or reserved != 0:
            raise MerkleError(f"Invalid TBM9 header (n={n}, node_count={node_count}, reserved={reserved})")
        expected_len = TBM9_HEADER_BYTES + node_count * 32
        if len(data) != expected_len:
            raise MerkleError(f"TBM9 length {len(data)} != expected {expected_len}")
        nodes = tuple(
            data[TBM9_HEADER_BYTES + i * 32 : TBM9_HEADER_BYTES + (i + 1) * 32]
            for i in range(node_count)
        )
        # Extract leaves and verify every internal node hash
        leaves: list[bytes] = []

        def _verify(pos: int, length: int) -> tuple[bytes, int]:
            if length == 1:
                leaves.append(nodes[pos])
                return nodes[pos], pos + 1
            k = largest_power_of_two_less_than(length)
            left, next_pos = _verify(pos + 1, k)
            right, end_pos = _verify(next_pos, length - k)
            expected_parent = hash_node(left, right)
            if nodes[pos] != expected_parent:
                raise MerkleError(f"TBM9 internal node hash mismatch at preorder index {pos}")
            return expected_parent, end_pos

        _, end = _verify(0, n)
        if end != node_count:
            raise MerkleError("TBM9 preorder traversal length mismatch")
        return cls(leaf_hashes=tuple(leaves), preorder_nodes=nodes)

    def inclusion_proof(self, leaf_index: int) -> list[bytes]:
        """RFC 6962 §2.1.1 audit path (bottom-up sibling hashes) for leaf_index."""
        n = self.size
        if not (0 <= leaf_index < n):
            raise MerkleError(f"leaf_index {leaf_index} out of bounds [0, {n})")
        return _audit_path(self.leaf_hashes, leaf_index, 0, n)

    def consistency_proof(self, first_size: int) -> list[bytes]:
        """RFC 6962 §2.1.2 consistency proof from tree size first_size -> self.size."""
        n = self.size
        if not (1 <= first_size <= n):
            raise MerkleError(f"first_size {first_size} must satisfy 1 <= m <= n ({n})")
        if first_size == n:
            return []
        return _subproof(self.leaf_hashes, first_size, 0, n, True)


def _subtree_hash(leaves: Sequence[bytes], start: int, length: int) -> bytes:
    if length == 1:
        return leaves[start]
    k = largest_power_of_two_less_than(length)
    return hash_node(
        _subtree_hash(leaves, start, k),
        _subtree_hash(leaves, start + k, length - k),
    )


def _audit_path(leaves: Sequence[bytes], idx: int, start: int, length: int) -> list[bytes]:
    if length == 1:
        return []
    k = largest_power_of_two_less_than(length)
    if idx < k:
        path = _audit_path(leaves, idx, start, k)
        path.append(_subtree_hash(leaves, start + k, length - k))
        return path
    path = _audit_path(leaves, idx - k, start + k, length - k)
    path.append(_subtree_hash(leaves, start, k))
    return path


def verify_inclusion_proof(
    *,
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof (strictly rejects forged/extra/missing nodes)."""
    if len(leaf_hash) != 32 or len(expected_root) != 32:
        return False
    if tree_size < 1 or not (0 <= leaf_index < tree_size):
        return False
    if any(len(p) != 32 for p in proof):
        return False

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            r = hash_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def _subproof(
    leaves: Sequence[bytes],
    m: int,
    start: int,
    length: int,
    b: bool,
) -> list[bytes]:
    if m == length:
        return [] if b else [_subtree_hash(leaves, start, length)]
    k = largest_power_of_two_less_than(length)
    if m <= k:
        path = _subproof(leaves, m, start, k, b)
        path.append(_subtree_hash(leaves, start + k, length - k))
        return path
    path = _subproof(leaves, m - k, start + k, length - k, False)
    path.append(_subtree_hash(leaves, start, k))
    return path


def verify_consistency_proof(
    *,
    first_size: int,
    second_size: int,
    first_root: bytes,
    second_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 6962 §2.1.2 consistency proof between two tree heads."""
    if len(first_root) != 32 or len(second_root) != 32:
        return False
    if first_size < 1 or second_size < first_size:
        return False
    if first_size == second_size:
        return len(proof) == 0 and first_root == second_root
    if not proof or any(len(p) != 32 for p in proof):
        return False

    nodes = list(proof)
    # If first_size is an exact power of 2, prepend first_root per RFC 6962-bis §2.1.4.2
    if (first_size & (first_size - 1)) == 0:
        nodes = [first_root] + nodes

    fn = first_size - 1
    sn = second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]
    for c in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = hash_node(c, fr)
            sr = hash_node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hash_node(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == first_root and sr == second_root
