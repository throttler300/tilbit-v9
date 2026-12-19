-- Phase 2 operational columns closing Claude R25 P2 #5 and P2 #6 without modifying Tier 1 contracts.
ALTER TABLE parquet_files
  ADD COLUMN IF NOT EXISTS gc_purged_at_us BIGINT;

ALTER TABLE merkle_roots
  ADD COLUMN IF NOT EXISTS rekor_retry_count INTEGER NOT NULL DEFAULT 0 CHECK (rekor_retry_count >= 0);

ALTER TABLE datasets
  ADD COLUMN IF NOT EXISTS datasets_marker_written BOOLEAN NOT NULL DEFAULT FALSE;
