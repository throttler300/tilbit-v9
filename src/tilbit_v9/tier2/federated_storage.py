"""Tier 2/3 Plug-and-Play Federated Storage, Content-Addressed Dedup,
Hash-Only / Paid-Through WORM Receipts, and Conditional-GET Revocation Polling.

Kills Claude Pass 2 Red-Team:
- P0-2: 10-year raw Object Lock WORM trap (replaces raw 10-yr lock with <2 KB hash-only
  Merkle receipts + paid-through raw tile retention + 90-day export wind-down clause;
  strictly blocks starter credits from writing WORM receipts).
- P1-1: $38.88/mo per-second S3 LIST polling (replaces LIST with single-object
  ETag / If-None-Match conditional GET returning 304 Not Modified).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from tilbit_v9.tier1.crypto import jcs_dumps
from tilbit_v9.tier2.storage import (
    ObjectAlreadyExistsError,
    ObjectNotFoundError,
    WormImmutabilityError,
)

WIND_DOWN_EXPORT_DAYS = 90
WIND_DOWN_EXPORT_US = WIND_DOWN_EXPORT_DAYS * 86_400 * 1_000_000


class WormPolicyError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass
class BackendOpCounters:
    put_ops: int = 0
    get_ops: int = 0
    conditional_get_200_ops: int = 0
    conditional_get_304_ops: int = 0
    delete_ops: int = 0
    list_ops: int = 0
    stored_bytes: int = 0
    egress_bytes: int = 0


@runtime_checkable
class StorageBackend(Protocol):
    backend_kind: Literal["MANAGED_R2", "BYOB_S3", "DEDUP_POOL"]
    counters: BackendOpCounters

    def put_object(self, key: str, data: bytes, *, immutable: bool = False) -> str: ...
    def get_object(self, key: str) -> tuple[bytes, str]: ...
    def get_conditional(self, key: str, *, if_none_match: str | None) -> tuple[int, str, bytes | None]: ...
    def head_object(self, key: str) -> tuple[int, str] | None: ...
    def delete_object(self, key: str) -> bool: ...


class ManagedR2Backend:
    """In-memory local simulation of Cloudflare R2 / S3 with ETag conditional GET & op accounting."""

    backend_kind: Literal["MANAGED_R2", "BYOB_S3", "DEDUP_POOL"] = "MANAGED_R2"

    def __init__(self, bucket_name: str = "tilbit-managed-r2") -> None:
        self.bucket_name = bucket_name
        self._objects: dict[str, bytes] = {}
        self._etags: dict[str, str] = {}
        self._immutable: set[str] = set()
        self.counters = BackendOpCounters()

    @staticmethod
    def _compute_etag(data: bytes) -> str:
        return '"' + hashlib.sha256(data).hexdigest()[:32] + '"'

    def put_object(self, key: str, data: bytes, *, immutable: bool = False) -> str:
        if key in self._immutable:
            raise WormImmutabilityError(f"Immutable object cannot be overwritten: {key}")
        if immutable and key in self._objects:
            raise ObjectAlreadyExistsError(f"Immutable object already exists: {key}")
        prev = self._objects.get(key)
        if prev is not None:
            self.counters.stored_bytes -= len(prev)
        self._objects[key] = bytes(data)
        etag = self._compute_etag(data)
        self._etags[key] = etag
        if immutable:
            self._immutable.add(key)
        self.counters.put_ops += 1
        self.counters.stored_bytes += len(data)
        return etag

    def get_object(self, key: str) -> tuple[bytes, str]:
        if key not in self._objects:
            raise ObjectNotFoundError(key)
        data = self._objects[key]
        self.counters.get_ops += 1
        self.counters.egress_bytes += len(data)
        return data, self._etags[key]

    def get_conditional(self, key: str, *, if_none_match: str | None) -> tuple[int, str, bytes | None]:
        """Single-object ETag conditional GET (returns 304 with 0 egress bytes when unchanged)."""
        if key not in self._objects:
            raise ObjectNotFoundError(key)
        etag = self._etags[key]
        if if_none_match is not None and if_none_match == etag:
            self.counters.conditional_get_304_ops += 1
            return 304, etag, None
        data = self._objects[key]
        self.counters.conditional_get_200_ops += 1
        self.counters.egress_bytes += len(data)
        return 200, etag, data

    def head_object(self, key: str) -> tuple[int, str] | None:
        if key not in self._objects:
            return None
        return len(self._objects[key]), self._etags[key]

    def delete_object(self, key: str) -> bool:
        if key in self._immutable:
            raise WormImmutabilityError(f"Cannot delete immutable object: {key}")
        prev = self._objects.pop(key, None)
        self._etags.pop(key, None)
        if prev is not None:
            self.counters.stored_bytes -= len(prev)
            self.counters.delete_ops += 1
            return True
        return False


class CustomerByobBackend(ManagedR2Backend):
    """Customer-owned BYOB bucket (S3/R2/B2/NAS): Tilbit stores zero raw bytes on its balance sheet."""

    backend_kind: Literal["MANAGED_R2", "BYOB_S3", "DEDUP_POOL"] = "BYOB_S3"

    def __init__(self, customer_bucket_uri: str) -> None:
        super().__init__(bucket_name=customer_bucket_uri)


@dataclass
class DedupPutResult:
    tile_sha256_hex: str
    storage_uri: str
    deduplicated: bool
    logical_bytes: int
    physical_bytes_added: int
    ref_count: int


class ContentAddressedDedupPool:
    """Global content-addressed spatial tile store: identical TB9T tiles stored physically once."""

    backend_kind: Literal["MANAGED_R2", "BYOB_S3", "DEDUP_POOL"] = "DEDUP_POOL"

    def __init__(self, backing: StorageBackend) -> None:
        self._backing = backing
        self._refs: dict[str, set[str]] = {}  # sha256_hex -> set of dataset_id:tile_id
        self._paid_through: dict[str, int] = {}  # sha256_hex -> max paid_through_us across refs
        self.logical_bytes_ingested: int = 0
        self.physical_bytes_stored: int = 0

    @property
    def counters(self) -> BackendOpCounters:
        return self._backing.counters

    @property
    def dedup_ratio(self) -> float:
        if self.physical_bytes_stored == 0:
            return 1.0
        return self.logical_bytes_ingested / self.physical_bytes_stored

    def put_tile(
        self,
        *,
        dataset_id: str,
        tile_id: str,
        tile_bytes: bytes,
        paid_through_us: int,
    ) -> DedupPutResult:
        sha_hex = hashlib.sha256(tile_bytes).hexdigest()
        key = f"tiles/sha256/{sha_hex[:2]}/{sha_hex}.tb9t"
        ref_key = f"{dataset_id}:{tile_id}"
        self.logical_bytes_ingested += len(tile_bytes)

        existing_refs = self._refs.get(sha_hex)
        if existing_refs is not None and len(existing_refs) > 0:
            existing_refs.add(ref_key)
            self._paid_through[sha_hex] = max(self._paid_through[sha_hex], paid_through_us)
            return DedupPutResult(
                tile_sha256_hex=sha_hex,
                storage_uri=key,
                deduplicated=True,
                logical_bytes=len(tile_bytes),
                physical_bytes_added=0,
                ref_count=len(existing_refs),
            )

        self._backing.put_object(key, tile_bytes, immutable=False)
        self._refs[sha_hex] = {ref_key}
        self._paid_through[sha_hex] = paid_through_us
        self.physical_bytes_stored += len(tile_bytes)
        return DedupPutResult(
            tile_sha256_hex=sha_hex,
            storage_uri=key,
            deduplicated=False,
            logical_bytes=len(tile_bytes),
            physical_bytes_added=len(tile_bytes),
            ref_count=1,
        )

    def extend_retention(self, tile_sha256_hex: str, new_paid_through_us: int) -> int:
        """Monotonic retention extension (can lengthen on renewal, never shorten)."""
        if tile_sha256_hex not in self._paid_through:
            raise ObjectNotFoundError(tile_sha256_hex)
        cur = self._paid_through[tile_sha256_hex]
        if new_paid_through_us < cur:
            raise WormPolicyError(
                "RETENTION_CANNOT_SHORTEN",
                f"Cannot shorten paid_through_us from {cur} to {new_paid_through_us}",
            )
        self._paid_through[tile_sha256_hex] = new_paid_through_us
        return new_paid_through_us

    def purge_expired_tiles(self, *, now_us: int) -> list[str]:
        """Cleanly purge raw tiles past (paid_through_us + 90-day export wind-down)."""
        purged: list[str] = []
        for sha_hex, pt_us in list(self._paid_through.items()):
            if now_us >= pt_us + WIND_DOWN_EXPORT_US:
                key = f"tiles/sha256/{sha_hex[:2]}/{sha_hex}.tb9t"
                head = self._backing.head_object(key)
                if head is not None:
                    self.physical_bytes_stored -= head[0]
                self._backing.delete_object(key)
                self._refs.pop(sha_hex, None)
                self._paid_through.pop(sha_hex, None)
                purged.append(sha_hex)
        return purged

    def get_tile(self, tile_sha256_hex: str) -> bytes:
        key = f"tiles/sha256/{tile_sha256_hex[:2]}/{tile_sha256_hex}.tb9t"
        data, _ = self._backing.get_object(key)
        if hashlib.sha256(data).hexdigest() != tile_sha256_hex:
            raise WormPolicyError("CORRUPT_TILE", f"SHA-256 mismatch reading {key}")
        return data


@dataclass(frozen=True, slots=True)
class WormHashReceipt:
    receipt_key: str
    receipt_bytes: int
    merkle_root_hex: str
    tile_count: int
    paid_through_us: int
    wind_down_export_days: int


class HashOnlyWormRegistry:
    """Hash-only immutable WORM receipts (<2 KB each). Raw multi-GB tiles are NEVER 10-yr locked."""

    def __init__(self, worm_backend: StorageBackend) -> None:
        self._worm = worm_backend

    def write_commit_receipt(
        self,
        *,
        dataset_id: str,
        commit_id: str,
        merkle_root_hex: str,
        tile_hashes_hex: list[str],
        paid_through_us: int,
        funded_by_paid_cash: bool,
        created_at_us: int,
    ) -> WormHashReceipt:
        if not funded_by_paid_cash:
            raise WormPolicyError(
                "WORM_REQUIRES_PAID_BALANCE",
                "Starter/trial credits are strictly blocked from writing immutable WORM receipts",
            )
        payload = {
            "schema": "TB9-WORM-HASH-RECEIPT-V1",
            "dataset_id": dataset_id,
            "commit_id": commit_id,
            "merkle_root_sha256": merkle_root_hex,
            "tile_count": len(tile_hashes_hex),
            "tile_manifest_sha256": hashlib.sha256(
                "\n".join(sorted(tile_hashes_hex)).encode("utf-8")
            ).hexdigest(),
            "paid_through_us": paid_through_us,
            "wind_down_export_days": WIND_DOWN_EXPORT_DAYS,
            "created_at_us": created_at_us,
        }
        raw = jcs_dumps(payload)
        if len(raw) > 2048:
            raise WormPolicyError("RECEIPT_TOO_LARGE", f"Hash-only WORM receipt exceeded 2 KiB ({len(raw)} B)")
        key = f"worm/receipts/{dataset_id}/{commit_id}.json"
        self._worm.put_object(key, raw, immutable=True)
        return WormHashReceipt(
            receipt_key=key,
            receipt_bytes=len(raw),
            merkle_root_hex=merkle_root_hex,
            tile_count=len(tile_hashes_hex),
            paid_through_us=paid_through_us,
            wind_down_export_days=WIND_DOWN_EXPORT_DAYS,
        )


class RevocationEpochPoller:
    """Replaces 1 Hz S3 LIST ($38.88/mo for 3 hot datasets) with ETag Conditional GET (~$1/mo)."""

    def __init__(self, backend: StorageBackend, key: str = "control/revocation_epoch.json") -> None:
        self._backend = backend
        self._key = key
        self._last_etag: str | None = None
        self._cached_epoch: dict[str, Any] | None = None

    def publish_epoch(self, *, epoch_seq: int, revoked_grant_ids: list[str], updated_at_us: int) -> str:
        payload = jcs_dumps({
            "epoch_seq": epoch_seq,
            "revoked_grant_ids": sorted(revoked_grant_ids),
            "updated_at_us": updated_at_us,
        })
        return self._backend.put_object(self._key, payload, immutable=False)

    def poll(self) -> tuple[int, dict[str, Any]]:
        """Poll revocation epoch via Conditional GET (304 Not Modified -> 0 bytes, 0 LIST ops)."""
        status, etag, data = self._backend.get_conditional(self._key, if_none_match=self._last_etag)
        if status == 304:
            assert self._cached_epoch is not None
            return 304, self._cached_epoch
        assert data is not None
        self._last_etag = etag
        self._cached_epoch = json.loads(data.decode("utf-8"))
        return 200, self._cached_epoch
