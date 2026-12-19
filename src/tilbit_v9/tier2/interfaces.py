"""Tier 2 structural interface contracts (Phase 2 implementation targets)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence
from uuid import UUID


@dataclass(frozen=True, slots=True)
class KeyGateDecision:
    allowed: bool
    write_fence_gen: int
    reason: str | None = None


class DatasetKeyGate(Protocol):
    """Authoritative live erasure/revocation fence and sole key vault writer."""

    def check_auth(
        self,
        *,
        dataset_id: UUID,
        grant_id: UUID | None,
        expected_gen: int,
    ) -> KeyGateDecision: ...

    def publish_key(
        self,
        *,
        dataset_id: UUID,
        dek_id: UUID,
        purpose: str,
        write_fence_gen: int,
        envelope_json: bytes,
    ) -> None: ...

    def seal_and_purge(self, *, dataset_id: UUID, new_write_fence_gen: int) -> None: ...


class IngestPipeline(Protocol):
    """Unified single-path ingest pipeline contract (Phase 2)."""

    def commit_upload(self, *, upload_id: UUID, processing_attempt_id: UUID) -> Sequence[UUID]: ...


class CompactionEngine(Protocol):
    """Single-transaction ACID compaction contract (Phase 2)."""

    def run_compaction(self, *, dataset_id: UUID, compaction_lock_id: UUID) -> Sequence[UUID]: ...


class DailyAnchorer(Protocol):
    """Strictly ordered daily Merkle anchoring + Rekor v2 / TSA contract (Phase 2)."""

    def anchor_utc_day(self, *, anchor_date: str) -> str: ...
