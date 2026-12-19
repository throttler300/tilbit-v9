"""Part A Normative TBM9 Merkle, Level 1/2 Leaf, Inclusion/Consistency & WORM Tests."""

from __future__ import annotations

import hashlib
import pytest

from tilbit_v9.tier1.crypto import (
    compute_annotation_sha256,
    compute_canonical_geom_commitment,
    compute_plaintext_commitment,
    compute_record_commitment,
    jcs_dumps,
)
from tilbit_v9.tier1.geodesy import encode_point_wkb
from tilbit_v9.tier1.merkle import (
    MerkleError,
    Tbm9Tree,
    build_l1_leaf_preimage,
    build_l2_leaf_preimage,
    compute_grant_revocation_payload_sha256,
    compute_tombstone_sha256,
    hash_leaf,
    verify_consistency_proof,
    verify_inclusion_proof,
)


class TestNormativeMerkleVectors:
    def test_tree_layout_vectors_n_1_3_5_6(self) -> None:
        items = [b"a", b"b", b"c", b"d", b"e", b"f"]
        assert Tbm9Tree.from_leaf_preimages(items[:1]).root.hex() == "022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c"
        assert Tbm9Tree.from_leaf_preimages(items[:3]).root.hex() == "36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1"
        assert Tbm9Tree.from_leaf_preimages(items[:5]).root.hex() == "fe14a5426fbd70c0fa73f52342afed0da0bd23c4838662ccf6b88a3070ead97b"
        assert Tbm9Tree.from_leaf_preimages(items[:6]).root.hex() == "e069fc12e231ccfd4516bf1617945fb3ccd5cc8910d92d6265289f088f777fdd"

    def test_level1_185b_leaf_vector(self) -> None:
        wkb = encode_point_wkb(-93.125, 42.875, 310.5)
        salt = b"\x00" * 16
        props = b'{"a":1}'
        cg_comm = compute_canonical_geom_commitment(salt_16b=salt, canonical_geometry_wkb=wkb)
        pt_comm = compute_plaintext_commitment(salt_16b=salt, source_geometry_wkb=wkb, props_jcs_utf8=props)
        rec_comm = compute_record_commitment(
            record_id="01941234-5678-7000-8000-000000000001",
            dataset_id="01941234-5678-7000-8000-000000000010",
            owner_id="01941234-5678-7000-8000-000000000002",
            data_class="B",
            visibility="public",
            privacy_tier="NONE",
            observed_at_us=1766016000000000,
            source_crs="EPSG:9989",
            coord_epoch_microyr=None,
            vertical_datum="ELLIPSOID_GRS80",
            horizontal_accuracy_um=None,
            vertical_accuracy_um=None,
            sensor_grade="UNKNOWN",
            transform_pipeline_id="tb9-xform-test",
            canonical_geom_commitment=cg_comm,
            plaintext_commitment=pt_comm,
        )
        preimage = build_l1_leaf_preimage(
            record_id="01941234-5678-7000-8000-000000000001",
            producer_sig=None,
            payload_sha256=pt_comm,  # vis=pub: payload_sha256 == plaintext_commitment
            plaintext_commitment=pt_comm,
            record_commitment=rec_comm,
            data_class="B",
        )
        assert len(preimage) == 185
        assert hash_leaf(preimage).hex() == "d73de598621d5cf4c6416c397063bb6836ded9b4e2871b8c3d3b364a16b7828a"

    def test_level2_3_event_sequence_vector(self) -> None:
        ds = "01941234-5678-7000-8000-000000000010"
        rec = "01941234-5678-7000-8000-000000000001"
        ann_sha = compute_annotation_sha256(
            salt_16b=bytes.fromhex("00112233445566778899aabbccddeeff"),
            ann_jcs_utf8=b'{"note":"ok"}',
        ).hex()

        p1 = hashlib.sha256(jcs_dumps({"annotation_sha256": ann_sha, "record_id": rec})).digest()
        p2 = hashlib.sha256(jcs_dumps({"annotation_sha256": ann_sha, "record_id": rec})).digest()
        p3 = compute_grant_revocation_payload_sha256(
            dataset_id=ds,
            grant_id="01941234-5678-7000-8000-000000000025",
            revoked_at_us=1766016000000000,
        )

        e1 = build_l2_leaf_preimage(
            anchor_seq=1,
            event_id="01941234-5678-7000-8000-000000000101",
            dataset_id=ds,
            event_type="RECORD_DISPUTED",
            payload_sha256=p1,
            created_at_us=1766016000000000,
        )
        e2 = build_l2_leaf_preimage(
            anchor_seq=2,
            event_id="01941234-5678-7000-8000-000000000102",
            dataset_id=ds,
            event_type="RECORD_CORROBORATED",
            payload_sha256=p2,
            created_at_us=1766016000000001,
        )
        e3 = build_l2_leaf_preimage(
            anchor_seq=3,
            event_id="01941234-5678-7000-8000-000000000103",
            dataset_id=ds,
            event_type="GRANT_REVOKED",
            payload_sha256=p3,
            created_at_us=1766016000000002,
        )

        assert hash_leaf(e1).hex() == "ad4ad6e86862dc6f056d29d73d58ab3358abe37205963e85a328c4f7e928c89d"
        assert hash_leaf(e2).hex() == "a22e1de75b4182e95cb3b4913eed1585e5ec66c2be5b1a652c6d3b8073c5eabd"
        assert hash_leaf(e3).hex() == "ac9047078b7b7fce8739eca731ba0228626bf8fc4f6820bc3d621eb7b4a60ea1"

        tree = Tbm9Tree.from_leaf_preimages([e1, e2, e3])
        assert tree.root.hex() == "287e8657ce6386378fbe57f37949e78ed829aa750d831916c232b10a90974988"


class TestTbm9SerializationAndProofs:
    def test_tbm9_roundtrip_and_tamper_detection(self) -> None:
        tree = Tbm9Tree.from_leaf_preimages([f"leaf-{i}".encode() for i in range(7)])
        raw = tree.to_tbm9_bytes()
        assert len(raw) == 16 + (2 * 7 - 1) * 32
        parsed = Tbm9Tree.from_tbm9_bytes(raw)
        assert parsed.root == tree.root and parsed.leaf_hashes == tree.leaf_hashes

        # Flip 1 bit in root hash -> rejected
        bad = bytearray(raw)
        bad[16] ^= 0x01
        with pytest.raises(MerkleError, match="hash mismatch"):
            Tbm9Tree.from_tbm9_bytes(bytes(bad))

        # Empty tree forbidden
        with pytest.raises(MerkleError):
            Tbm9Tree.from_leaf_preimages([])

    def test_inclusion_proofs_and_forged_rejection(self) -> None:
        for n in range(1, 13):
            leaves = [f"rec-{i}".encode() for i in range(n)]
            tree = Tbm9Tree.from_leaf_preimages(leaves)
            for idx in range(n):
                proof = tree.inclusion_proof(idx)
                assert verify_inclusion_proof(
                    leaf_hash=tree.leaf_hashes[idx],
                    leaf_index=idx,
                    tree_size=n,
                    proof=proof,
                    expected_root=tree.root,
                )
                # Forged: wrong index
                if n > 1:
                    assert not verify_inclusion_proof(
                        leaf_hash=tree.leaf_hashes[idx],
                        leaf_index=(idx + 1) % n,
                        tree_size=n,
                        proof=proof,
                        expected_root=tree.root,
                    )
                # Forged: mutated proof sibling
                if proof:
                    bad_proof = list(proof)
                    bad_proof[0] = bytes([bad_proof[0][0] ^ 0xFF]) + bad_proof[0][1:]
                    assert not verify_inclusion_proof(
                        leaf_hash=tree.leaf_hashes[idx],
                        leaf_index=idx,
                        tree_size=n,
                        proof=bad_proof,
                        expected_root=tree.root,
                    )
                # Forged: extra trailing hash
                assert not verify_inclusion_proof(
                    leaf_hash=tree.leaf_hashes[idx],
                    leaf_index=idx,
                    tree_size=n,
                    proof=[*proof, b"\x00" * 32],
                    expected_root=tree.root,
                )

    def test_consistency_proofs_and_forged_rejection(self) -> None:
        all_leaves = [f"ev-{i}".encode() for i in range(12)]
        trees = {n: Tbm9Tree.from_leaf_preimages(all_leaves[:n]) for n in range(1, 13)}
        for m in range(1, 13):
            for n in range(m, 13):
                proof = trees[n].consistency_proof(m)
                assert verify_consistency_proof(
                    first_size=m,
                    second_size=n,
                    first_root=trees[m].root,
                    second_root=trees[n].root,
                    proof=proof,
                )
                if m < n:
                    # Forged: wrong old root
                    bad_root = bytes([trees[m].root[0] ^ 0x01]) + trees[m].root[1:]
                    assert not verify_consistency_proof(
                        first_size=m,
                        second_size=n,
                        first_root=bad_root,
                        second_root=trees[n].root,
                        proof=proof,
                    )
                    # Forged: extra node
                    assert not verify_consistency_proof(
                        first_size=m,
                        second_size=n,
                        first_root=trees[m].root,
                        second_root=trees[n].root,
                        proof=[*proof, b"\x11" * 32],
                    )

    def test_worm_tombstone_sha256_deterministic(self) -> None:
        d1 = compute_tombstone_sha256(
            created_at_us=1766016000000000,
            dataset_id="01941234-5678-7000-8000-000000000010",
            event_id="01941234-5678-7000-8000-000000000201",
            new_dek_write_fence_gen=2,
        )
        d2 = compute_tombstone_sha256(
            created_at_us=1766016000000000,
            dataset_id="01941234-5678-7000-8000-000000000010",
            event_id="01941234-5678-7000-8000-000000000201",
            new_dek_write_fence_gen=2,
        )
        assert len(d1) == 32 and d1 == d2
