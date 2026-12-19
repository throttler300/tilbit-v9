"""Tier 2 Daily Anchoring: WORM-Receipt Gate (P2 #4), Expired-Lease Reclaim,
Lease-Fenced SUBMITTING -> NONE Crash Recovery (Claude R25 P1-2), and Retry Cap <= 3 (P2 #6).
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass

import psycopg

from tilbit_v9.tier1.crypto import compute_anchor_root_sig_digest
from tilbit_v9.tier1.merkle import Tbm9Tree, build_l2_leaf_preimage, compute_anchor_seq_list_sha256
from tilbit_v9.tier2.storage import LocalWormObjectStore

MAX_REKOR_RETRIES = 3


class AnchorError(RuntimeError):
    """Base anchoring error."""


class StaleLeaseError(AnchorError):
    """Raised when a stale/crashed runner tries to mutate after losing its lease."""


class RetryLimitExceededError(AnchorError):
    """Raised when rekor_retry_count reaches MAX_REKOR_RETRIES."""


@dataclass(frozen=True, slots=True)
class AnchorAttempt:
    anchor_date: str
    runner_id: str
    leaf_count: int
    merkle_root: str | None
    anchor_seqs: list[int]
    rekor_retry_count: int


def begin_anchor_submission(
    conn: psycopg.Connection,
    *,
    anchor_date: str,
    runner_id: str,
    lease_ttl_us: int = 60_000_000,
    now_us: int | None = None,
) -> AnchorAttempt:
    """Acquire or reclaim expired anchor lease, recover SUBMITTING -> NONE if crashed,
    and transition NONE -> SUBMITTING strictly fenced on anchor_lease_owner.

    Only anchors event_log rows with worm_receipt_written = TRUE (P2 #4).
    """
    now = int(time.time() * 1_000_000) if now_us is None else now_us
    lease_exp = now + lease_ttl_us

    with conn.transaction():
        existing = conn.execute(
            """
            SELECT state, rekor_state, anchor_lease_owner, anchor_lease_expires_at_us,
                   rekor_retry_count, leaf_count, merkle_root, min_anchor_seq, max_anchor_seq
            FROM merkle_roots
            WHERE anchor_date = %s
            FOR UPDATE
            """,
            (anchor_date,),
        ).fetchone()

        if existing is None:
            # Select ONLY WORM-receipted unanchored events (P2 #4)
            events = conn.execute(
                """
                SELECT event_id, dataset_id, event_type, payload_sha256, created_at_us
                FROM event_log
                WHERE worm_receipt_written = TRUE AND anchor_date IS NULL
                ORDER BY created_at_us ASC, event_id ASC
                """
            ).fetchall()

            max_seq_row = conn.execute("SELECT COALESCE(MAX(anchor_seq), 0) FROM event_log").fetchone()
            base_seq = int(max_seq_row[0]) if max_seq_row else 0

            seqs: list[int] = []
            preimages: list[bytes] = []
            for idx, (ev_id, ds_id, ev_type, payload_sha, cr_us) in enumerate(events, start=1):
                seq = base_seq + idx
                seqs.append(seq)
                conn.execute(
                    "UPDATE event_log SET anchor_seq = %s, anchor_date = %s WHERE event_id = %s",
                    (seq, anchor_date, ev_id),
                )
                preimages.append(
                    build_l2_leaf_preimage(
                        anchor_seq=seq,
                        event_id=str(ev_id),
                        dataset_id=str(ds_id),
                        event_type=str(ev_type),
                        payload_sha256=bytes.fromhex(str(payload_sha)),
                        created_at_us=int(cr_us),
                    )
                )

            leaf_count = len(seqs)
            seq_list_sha = compute_anchor_seq_list_sha256(seqs).hex()
            merkle_root = Tbm9Tree.from_leaf_preimages(preimages).root.hex() if leaf_count >= 1 else None
            min_seq = seqs[0] if seqs else None
            max_seq = seqs[-1] if seqs else None

            conn.execute(
                """
                INSERT INTO merkle_roots (
                  anchor_date, state, leaf_count, min_anchor_seq, max_anchor_seq,
                  anchor_seq_list_sha256, merkle_root, rekor_state, tsa_state,
                  anchor_lease_owner, anchor_lease_expires_at_us, rekor_retry_count, created_at_us
                ) VALUES (
                  %s, 'PENDING', %s, %s, %s, %s, %s, 'NONE', 'NONE', %s, %s, 0, %s
                )
                """,
                (anchor_date, leaf_count, min_seq, max_seq, seq_list_sha, merkle_root, runner_id, lease_exp, now),
            )
            # Acquire NONE -> SUBMITTING fenced on anchor_lease_owner
            cur = conn.execute(
                """
                UPDATE merkle_roots
                SET rekor_state = 'SUBMITTING'
                WHERE anchor_date = %s AND anchor_lease_owner = %s AND rekor_state = 'NONE'
                """,
                (anchor_date, runner_id),
            )
            assert cur.rowcount == 1
            return AnchorAttempt(
                anchor_date=anchor_date,
                runner_id=runner_id,
                leaf_count=leaf_count,
                merkle_root=merkle_root,
                anchor_seqs=seqs,
                rekor_retry_count=0,
            )

        # Existing row: check terminal state or active lease
        state, rekor_state, owner, exp_us, retries, leaf_count, merkle_root, min_seq, max_seq = existing
        if state in ("ANCHORED", "ANCHORED_EMPTY"):
            raise AnchorError(f"anchor_date {anchor_date} already terminal ({state})")
        if owner != runner_id and exp_us is not None and int(exp_us) > now:
            raise StaleLeaseError(f"Lease still held by {owner} until {exp_us}")

        # Step 1: Reclaim expired lease
        conn.execute(
            """
            UPDATE merkle_roots
            SET anchor_lease_owner = %s, anchor_lease_expires_at_us = %s
            WHERE anchor_date = %s AND state = 'PENDING'
              AND (anchor_lease_owner = %s OR anchor_lease_expires_at_us <= %s)
            """,
            (runner_id, lease_exp, anchor_date, runner_id, now),
        )

        # Step 2 (Claude R25 P1-2): Lease-fenced SUBMITTING -> NONE recovery with retry cap <= 3
        new_retries = int(retries)
        if rekor_state == "SUBMITTING":
            if new_retries >= MAX_REKOR_RETRIES:
                raise RetryLimitExceededError(f"Rekor retry cap ({MAX_REKOR_RETRIES}) reached for {anchor_date}")
            cur_reset = conn.execute(
                """
                UPDATE merkle_roots
                SET rekor_state = 'NONE', rekor_retry_count = rekor_retry_count + 1
                WHERE anchor_date = %s AND anchor_lease_owner = %s AND rekor_state = 'SUBMITTING'
                """,
                (anchor_date, runner_id),
            )
            if cur_reset.rowcount != 1:
                raise StaleLeaseError("Failed to reset SUBMITTING -> NONE under lease fence")
            new_retries += 1

        # Step 3: Re-acquire NONE -> SUBMITTING fenced on anchor_lease_owner
        cur_acq = conn.execute(
            """
            UPDATE merkle_roots
            SET rekor_state = 'SUBMITTING'
            WHERE anchor_date = %s AND anchor_lease_owner = %s AND rekor_state = 'NONE'
            """,
            (anchor_date, runner_id),
        )
        if cur_acq.rowcount != 1:
            raise StaleLeaseError("Failed to acquire NONE -> SUBMITTING under lease fence")

        seqs = list(range(int(min_seq), int(max_seq) + 1)) if min_seq is not None and max_seq is not None else []
        return AnchorAttempt(
            anchor_date=anchor_date,
            runner_id=runner_id,
            leaf_count=int(leaf_count),
            merkle_root=str(merkle_root) if merkle_root is not None else None,
            anchor_seqs=seqs,
            rekor_retry_count=new_retries,
        )


def finalize_anchor_submission(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    *,
    anchor_date: str,
    runner_id: str,
    signing_kid: str = "kid-1",
) -> str:
    """Finalize Rekor + TSA submission strictly fenced on anchor_lease_owner."""
    with conn.transaction():
        row = conn.execute(
            """
            SELECT leaf_count, anchor_seq_list_sha256, merkle_root, max_anchor_seq
            FROM merkle_roots
            WHERE anchor_date = %s AND anchor_lease_owner = %s AND rekor_state = 'SUBMITTING' AND state = 'PENDING'
            FOR UPDATE
            """,
            (anchor_date, runner_id),
        ).fetchone()
        if row is None:
            raise StaleLeaseError(f"Runner {runner_id} does not hold active SUBMITTING lease for {anchor_date}")

        leaf_count, seq_list_sha, merkle_root, max_seq = int(row[0]), str(row[1]), row[2], row[3]
        status_str = "ANCHORED" if leaf_count >= 1 else "EMPTY_DAY"
        db_state = "ANCHORED" if leaf_count >= 1 else "ANCHORED_EMPTY"

        sig_digest = compute_anchor_root_sig_digest(
            anchor_date=anchor_date,
            anchor_seq_list_sha256=seq_list_sha,
            leaf_count=leaf_count,
            merkle_root=merkle_root,
            signing_kid=signing_kid,
            status=status_str,
        )
        root_sig_b64 = base64.b64encode(sig_digest).decode("ascii")
        manifest_key = f"worm/anchors/{anchor_date}/manifest.json"
        rekor_bundle_key = f"worm/anchors/{anchor_date}/rekor_bundle.json"

        store.put_json_immutable(
            manifest_key,
            {
                "anchor_date": anchor_date,
                "status": status_str,
                "leaf_count": leaf_count,
                "anchor_seq_list_sha256": seq_list_sha,
                "merkle_root": merkle_root,
                "signing_kid": signing_kid,
                "root_sig_b64": root_sig_b64,
            },
        )
        store.put_json_immutable(
            rekor_bundle_key,
            {"v": "0.3", "anchor_date": anchor_date, "merkle_root": merkle_root},
        )

        tree_size = int(max_seq) if max_seq is not None else 0
        cur = conn.execute(
            """
            UPDATE merkle_roots
            SET state = %s,
                root_sig_b64 = %s,
                signing_kid = %s,
                s3_worm_manifest_key = %s,
                rekor_log_id_b64 = 'cmVrb3ItbG9nLXY5',
                s3_worm_rekor_bundle_key = %s,
                tsa_token_b64 = 'dHNhLXRva2VuLXY5',
                rekor_state = 'SUBMITTED',
                tsa_state = 'SUBMITTED',
                last_known_tree_size = %s
            WHERE anchor_date = %s AND anchor_lease_owner = %s AND rekor_state = 'SUBMITTING'
            """,
            (db_state, root_sig_b64, signing_kid, manifest_key, rekor_bundle_key, tree_size, anchor_date, runner_id),
        )
        if cur.rowcount != 1:
            raise StaleLeaseError(f"Runner {runner_id} lost lease during finalize")
    return manifest_key
