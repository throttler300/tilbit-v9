"""Part A Normative CBOR, AAD, Commitments, Envelope, TB9S & KMS Signing Vectors."""

from __future__ import annotations

import hashlib
import os
import pytest
from cryptography.exceptions import InvalidTag

from tilbit_v9.tier1.crypto import (
    CryptoValidationError,
    build_row_aad,
    compute_anchor_root_sig_digest,
    compute_annotation_sha256,
    compute_canonical_geom_commitment,
    compute_plaintext_commitment,
    compute_record_commitment,
    decode_row_cbor,
    decrypt_annotation,
    decrypt_row_envelope,
    encode_row_cbor,
    encrypt_annotation,
    encrypt_row_envelope,
    jcs_dumps,
    tb9s_decrypt_stream,
    tb9s_encrypt_stream,
    unwrap_dek_local,
    wrap_dek_local,
)
from tilbit_v9.tier1.geodesy import encode_point_wkb
from tilbit_v9.tier1.merkle import compute_anchor_seq_list_sha256


class TestNormativePartACryptoVectors:
    def test_108_byte_deterministic_cbor_vector(self) -> None:
        wkb = encode_point_wkb(-93.125, 42.875, 310.5)
        cbor = encode_row_cbor(
            props_jcs_utf8='{"a":1}',
            salt_16b=b"\x00" * 16,
            canonical_wkb=wkb,
            source_wkb=wkb,
            client_record_id="rec-1",
        )
        assert len(cbor) == 108
        assert hashlib.sha256(cbor).hexdigest() == "04722214534b1320d55fe40e424fb6028f1d976c21bf49932b56320c48d13b5d"
        decoded = decode_row_cbor(cbor)
        assert decoded["p"] == '{"a":1}' and decoded["cid"] == "rec-1"

    def test_level1_public_commitments_vector(self) -> None:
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

        assert cg_comm.hex() == "79bb1fb3366994c275c26aebedc5495f3526a0ab200289ec16e798e17e3d0a2f"
        assert pt_comm.hex() == "f6283eb7e5b4f59a1c4ad6da682b28bdcb9196c58409f25a1cfa238208e26dd2"
        assert rec_comm.hex() == "810c434d10397c605841206824167bace12c6d2a3c321559256ff08d9ab280e4"

    def test_vis_enc_record_commitment_and_row_aad_vector(self) -> None:
        wkb = encode_point_wkb(-93.125, 42.875, 310.5)
        salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        props = b'{"a":1}'

        cg_comm = compute_canonical_geom_commitment(salt_16b=salt, canonical_geometry_wkb=wkb)
        pt_comm = compute_plaintext_commitment(salt_16b=salt, source_geometry_wkb=wkb, props_jcs_utf8=props)
        rec_comm_enc = compute_record_commitment(
            record_id="01941234-5678-7000-8000-000000000001",
            dataset_id="01941234-5678-7000-8000-000000000010",
            owner_id="01941234-5678-7000-8000-000000000002",
            data_class="B",
            visibility="granted",
            privacy_tier="COARSE_INDEX",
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
        assert rec_comm_enc.hex() == "e9980231e55bbd7f6cdab7bb88ed2f5782fb05999ec53d68f534ec58d9d506e4"

        aad = build_row_aad(
            dek_id="01941234-5678-7000-8000-000000000031",
            file_nonce_prefix_64b=bytes.fromhex("0102030405060708"),
            row_index=0,
            file_id="01941234-5678-7000-8000-000000000021",
            dataset_id="01941234-5678-7000-8000-000000000010",
            record_id="01941234-5678-7000-8000-000000000001",
            owner_id="01941234-5678-7000-8000-000000000002",
            data_class="B",
            visibility="granted",
            privacy_tier="COARSE_INDEX",
            observed_at_us=1766016000000000,
            source_crs="EPSG:9989",
            coord_epoch_microyr=None,
            vertical_datum="ELLIPSOID_GRS80",
            transform_pipeline_id="tb9-xform-test",
            record_commitment=rec_comm_enc,
        )
        assert hashlib.sha256(aad).hexdigest() == "3e43527607e3aa249279606a64513a1635e1b44803b606006df8aa5b45447f7b"

        # AES-256-GCM envelope round-trip + tamper/wrong-AAD/wrong-key negative tests
        dek = os.urandom(32)
        prefix = bytes.fromhex("0102030405060708")
        cbor = encode_row_cbor(
            props_jcs_utf8=props, salt_16b=salt, canonical_wkb=wkb, source_wkb=wkb, client_record_id="rec-1"
        )
        ct = encrypt_row_envelope(dek=dek, file_nonce_prefix_64b=prefix, row_index=0, row_cbor=cbor, aad=aad)
        assert decrypt_row_envelope(dek=dek, file_nonce_prefix_64b=prefix, row_index=0, encrypted_envelope=ct, aad=aad) == cbor

        # Tampered ciphertext
        bad_ct = bytearray(ct)
        bad_ct[0] ^= 0x01
        with pytest.raises(InvalidTag):
            decrypt_row_envelope(dek=dek, file_nonce_prefix_64b=prefix, row_index=0, encrypted_envelope=bytes(bad_ct), aad=aad)

        # Wrong AAD
        with pytest.raises(InvalidTag):
            decrypt_row_envelope(dek=dek, file_nonce_prefix_64b=prefix, row_index=0, encrypted_envelope=ct, aad=aad + b"x")

        # Wrong key
        with pytest.raises(InvalidTag):
            decrypt_row_envelope(dek=os.urandom(32), file_nonce_prefix_64b=prefix, row_index=0, encrypted_envelope=ct, aad=aad)

    def test_annotation_commitment_and_kms_root_sig_vector(self) -> None:
        ann_sha = compute_annotation_sha256(
            salt_16b=bytes.fromhex("00112233445566778899aabbccddeeff"),
            ann_jcs_utf8=b'{"note":"ok"}',
        )
        assert ann_sha.hex() == "4e5c674641e98011da6c65fd3de40736e86baea9c812dc21c4a07e9e657c78ef"

        seq_sha = compute_anchor_seq_list_sha256([1, 2, 3, 4, 5, 6]).hex()
        assert seq_sha == "cf9598dc35aea3cbb28f709ce2fb9f173b82f206fb895303f61b96186815fdf2"

        root_sig_digest = compute_anchor_root_sig_digest(
            anchor_date="2026-12-18",
            anchor_seq_list_sha256=seq_sha,
            leaf_count=6,
            merkle_root="e069fc12e231ccfd4516bf1617945fb3ccd5cc8910d92d6265289f088f777fdd",
            signing_kid="kms-v9-2026",
            status="ANCHORED",
        )
        assert root_sig_digest.hex() == "76bb4f18c5b6f43cb00e24d4bc2de7da2fa8a721d1f57f24aaee1d07c736d291"

        # EMPTY_DAY domain separation
        empty_digest = compute_anchor_root_sig_digest(
            anchor_date="2026-12-19",
            anchor_seq_list_sha256=compute_anchor_seq_list_sha256([]).hex(),
            leaf_count=0,
            merkle_root=None,
            signing_kid="kms-v9-2026",
            status="EMPTY_DAY",
        )
        assert len(empty_digest) == 32


class TestTb9sStreamingAndDekWrap:
    def test_tb9s_multichunk_and_negative_cases(self) -> None:
        dek = os.urandom(32)
        ds = "01941234-5678-7000-8000-000000000010"
        up = "01941234-5678-7000-8000-000000000099"
        att = "01941234-5678-7000-8000-0000000000aa"
        pt = b"Tilbit v9 physical truth payload " * 100

        framed = tb9s_encrypt_stream(
            pt, staging_dek=dek, dataset_id=ds, upload_id=up, staging_attempt_id=att, chunk_bytes=256
        )
        assert tb9s_decrypt_stream(framed, staging_dek=dek, dataset_id=ds, upload_id=up, staging_attempt_id=att) == pt

        with pytest.raises(CryptoValidationError, match="TB9S_TRAILING_DATA"):
            tb9s_decrypt_stream(framed + b"\x00", staging_dek=dek, dataset_id=ds, upload_id=up, staging_attempt_id=att)

        with pytest.raises(CryptoValidationError, match="TB9S_TRUNCATED"):
            tb9s_decrypt_stream(framed[:-10], staging_dek=dek, dataset_id=ds, upload_id=up, staging_attempt_id=att)

        with pytest.raises(InvalidTag):
            tb9s_decrypt_stream(
                framed, staging_dek=dek, dataset_id=ds, upload_id=up,
                staging_attempt_id="01941234-5678-7000-8000-0000000000bb",
            )

    def test_dek_wrap_unwrap_and_annotation_envelope(self) -> None:
        kek = os.urandom(32)
        dek = os.urandom(32)
        env = wrap_dek_local(
            kek=kek, dek=dek,
            dataset_id="01941234-5678-7000-8000-000000000010",
            dek_id="01941234-5678-7000-8000-000000000031",
            purpose="parquet_file",
            write_fence_gen=1,
            file_id="01941234-5678-7000-8000-000000000021",
        )
        assert unwrap_dek_local(
            kek=kek, envelope=env,
            expected_dataset_id="01941234-5678-7000-8000-000000000010",
            expected_dek_id="01941234-5678-7000-8000-000000000031",
            expected_purpose="parquet_file",
            expected_write_fence_gen=1,
            expected_file_id="01941234-5678-7000-8000-000000000021",
        ) == dek

        with pytest.raises(CryptoValidationError, match="DEK_ENVELOPE_MISMATCH"):
            unwrap_dek_local(
                kek=kek, envelope=env,
                expected_dataset_id="01941234-5678-7000-8000-000000000010",
                expected_dek_id="01941234-5678-7000-8000-000000000031",
                expected_purpose="parquet_file",
                expected_write_fence_gen=2,
                expected_file_id="01941234-5678-7000-8000-000000000021",
            )

        ann_ct = encrypt_annotation(
            dek=dek,
            dataset_id="01941234-5678-7000-8000-000000000010",
            event_id="01941234-5678-7000-8000-000000000101",
            dek_id="01941234-5678-7000-8000-000000000031",
            plaintext_jcs=b'{"note":"ok"}',
        )
        assert decrypt_annotation(
            dek=dek,
            dataset_id="01941234-5678-7000-8000-000000000010",
            event_id="01941234-5678-7000-8000-000000000101",
            dek_id="01941234-5678-7000-8000-000000000031",
            encrypted_envelope=ann_ct,
        ) == b'{"note":"ok"}'

    def test_jcs_unsafe_integer_rejected(self) -> None:
        with pytest.raises(CryptoValidationError, match="UNSAFE_JSON_INTEGER"):
            jcs_dumps({"big": 1 << 53})
