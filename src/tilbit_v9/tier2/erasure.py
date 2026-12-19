"""Tier 2 Cryptographic Erasure & Bounded Self-Advancing Phase B Tile Scrub."""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from uuid import uuid4

import psycopg

from tilbit_v9.tier1.crypto import jcs_dumps
from tilbit_v9.tier1.merkle import compute_tombstone_sha256
from tilbit_v9.tier2.key_broker import KeyBroker
from tilbit_v9.tier2.storage import LocalWormObjectStore


class ErasureError(RuntimeError):
    """Raised on illegal or failed dataset erasure."""


@dataclass(frozen=True, slots=True)
class ErasureResult:
    dataset_id: str
    new_write_fence_gen: int
    step0_latency_ms: float
    step0_attempts: int
    purged_key_objects: int
    scrub_batch_counts: list[int]
    tombstone_key: str


def erase_dataset(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    key_broker: KeyBroker,
    *,
    dataset_id: str,
    scrub_batch_size: int = 2,
    max_step0_attempts: int = 5,
    now_us: int | None = None,
) -> ErasureResult:
    now = int(time.time() * 1_000_000) if now_us is None else now_us
    t0 = time.perf_counter()
    attempts = 0
    new_gen = 0

    # Step 0: FOR NO KEY UPDATE NOWAIT with bounded 55P03 jittered retry (<= 5 attempts)
    while True:
        attempts += 1
        try:
            with conn.transaction():
                row = conn.execute(
                    "SELECT status, visibility, dek_write_fence_gen FROM datasets WHERE dataset_id = %s FOR NO KEY UPDATE NOWAIT",
                    (dataset_id,),
                ).fetchone()
                if row is None:
                    raise ErasureError(f"Dataset {dataset_id} not found")
                status, visibility, current_gen = str(row[0]), str(row[1]), int(row[2])
                if visibility == "public":
                    raise ErasureError("422 PUBLIC_DATASET_ERASURE_FORBIDDEN: public datasets cannot be erased")
                if status != "ACTIVE":
                    raise ErasureError(f"Dataset {dataset_id} already in status={status}")
                new_gen = current_gen + 1
                conn.execute(
                    """
                    UPDATE datasets
                    SET status = 'ERASING',
                        dek_write_fence_gen = %s,
                        physical_cleanup_state = 'PENDING'
                    WHERE dataset_id = %s
                    """,
                    (new_gen, dataset_id),
                )
            break
        except psycopg.errors.LockNotAvailable:
            if attempts >= max_step0_attempts:
                raise ErasureError(f"Step 0 lock acquisition failed after {attempts} attempts (55P03)")
            time.sleep(random.uniform(0.005, 0.02))

    step0_ms = (time.perf_counter() - t0) * 1000.0

    # Step 1: Write immutable WORM erasure tombstone + DatasetKeyGate.sealAndPurge
    ev_id = str(uuid4())
    tombstone_sha = compute_tombstone_sha256(
        created_at_us=now,
        dataset_id=dataset_id,
        event_id=ev_id,
        new_dek_write_fence_gen=new_gen,
    ).hex()
    tombstone = {
        "v": 9,
        "op": "ERASE",
        "dataset_id": dataset_id,
        "new_dek_write_fence_gen": new_gen,
        "event_id": ev_id,
        "idempotency_key": f"erase:{dataset_id}",
        "created_at_us": now,
        "tombstone_sha256": tombstone_sha,
    }
    tombstone_key = f"worm/tombstones/{dataset_id}.json"
    store.put_json_immutable(tombstone_key, tombstone)

    purged_keys = key_broker.seal_and_purge(
        conn,
        dataset_id=dataset_id,
        new_write_fence_gen=new_gen,
    )

    with conn.transaction():
        ev_payload_sha = __import__("hashlib").sha256(
            jcs_dumps({"dataset_id": dataset_id, "tombstone_sha256": tombstone_sha})
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, worm_receipt_written, created_at_us)
            VALUES (%s, %s, 'DATASET_ERASED', %s, %s, TRUE, %s)
            ON CONFLICT (dataset_id, idempotency_key) DO NOTHING
            """,
            (ev_id, dataset_id, f"erase:{dataset_id}", ev_payload_sha, now),
        )

    # Step 2 (Phase B): Self-advancing bounded ctid LIMIT N tile scrub (Claude R25 P1-4)
    scrub_batches: list[int] = []
    while True:
        with conn.transaction():
            cur = conn.execute(
                """
                DELETE FROM parquet_file_tiles
                WHERE ctid IN (
                  SELECT ctid FROM parquet_file_tiles
                  WHERE dataset_id = %s
                  LIMIT %s
                )
                """,
                (dataset_id, scrub_batch_size),
            )
            deleted = cur.rowcount
        if deleted == 0:
            break
        scrub_batches.append(deleted)

    # Step 3: Finalize ERASED + COMPLETE
    with conn.transaction():
        conn.execute(
            "UPDATE parquet_files SET state = 'PURGED' WHERE dataset_id = %s AND state <> 'PURGED'",
            (dataset_id,),
        )
        conn.execute(
            "UPDATE datasets SET status = 'ERASED', physical_cleanup_state = 'COMPLETE' WHERE dataset_id = %s",
            (dataset_id,),
        )

    return ErasureResult(
        dataset_id=dataset_id,
        new_write_fence_gen=new_gen,
        step0_latency_ms=step0_ms,
        step0_attempts=attempts,
        purged_key_objects=purged_keys,
        scrub_batch_counts=scrub_batches,
        tombstone_key=tombstone_key,
    )
